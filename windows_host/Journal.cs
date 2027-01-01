using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Aao.WindowsHost
{
    // The authenticated prefix is never repaired, truncated, or rewritten here.
    // A pending write after process restart has an unknown outcome, even if its
    // caller believes no effect occurred. Recovery requires a separate decision.
    internal sealed class Journal : IDisposable
    {
        internal const int MaximumFrameBytes = 65536;
        internal const long MaximumFileBytes = 67108864;
        internal const long MaximumRecords = 65536;
        private const int MacBytes = 32;
        private static readonly byte[] KeyDomain = Encoding.UTF8.GetBytes("AAO.WindowsHost.Journal.Key.v1");
        private static readonly byte[] RecordDomain = Encoding.UTF8.GetBytes("AAO.WindowsHost.Journal.Record.v1");
        private static readonly string InitialHash = new string('0', 64);
        private static readonly HashSet<string> RecordFields = new HashSet<string>(StringComparer.Ordinal)
        {
            "version", "sequence", "previous_sha256", "timestamp", "request_id",
            "idempotency_key", "request_hash", "operation", "effect", "state",
            "started_at", "finished_at", "metadata"
        };
        private static readonly HashSet<string> MetadataFields = new HashSet<string>(StringComparer.Ordinal)
        {
            "status", "started_at", "finished_at", "execution_started", "byte_count",
            "sha256", "previous_sha256", "root_id", "relative_path", "volume_serial",
            "file_id", "parent_file_id", "snapshot_digest", "evidence_digest",
            "error_code", "temp_same_parent", "flushed"
        };
        private readonly object sync = new object();
        private readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
        private FileStream file;
        private byte[] journalKey;
        private long sequence;
        private string previousHash = InitialHash;
        private bool healthy = true;
        private bool writeBlocked;
        private bool tailTruncated;
        private bool disposed;
        private string failureCode;
        private Dictionary<string, object> openedFileIdentity;

        private sealed class Entry
        {
            internal string RequestId;
            internal string RequestHash;
            internal string Operation;
            internal string Effect;
            internal string State;
            internal string StartedAt;
            internal Dictionary<string, object> Metadata;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FlushFileBuffers(SafeFileHandle handle);

        internal Journal(string path, byte[] key)
        {
            if (String.IsNullOrEmpty(path) || key == null || key.Length < 32 || key.Length > 64)
                throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
            string fullPath = Path.GetFullPath(path);
            string root = Path.GetPathRoot(fullPath);
            if (root == null || root.Length != 3 || root[1] != ':' || root[2] != '\\')
                throw new WindowsHostFault("INVALID_JOURNAL_PATH");
            journalKey = Wire.Hmac(key, KeyDomain);
            try
            {
                try
                {
                    FileAttributes existing = File.GetAttributes(fullPath);
                    if ((existing & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                        throw new WindowsHostFault("INVALID_JOURNAL_PATH");
                }
                catch (FileNotFoundException) { }
                // The caller verifies the entire private parent chain. Existing
                // file ACLs are checked, never silently broadened or repaired.
                file = new FileStream(fullPath, FileMode.OpenOrCreate,
                    FileSystemRights.Read | FileSystemRights.Write, FileShare.None,
                    4096, FileOptions.WriteThrough, UserSecurity.FileAcl());
                openedFileIdentity = UserSecurity.VerifyPrivateHandle(file.SafeFileHandle);
                Load();
            }
            catch
            {
                if (file != null) file.Dispose();
                Array.Clear(journalKey, 0, journalKey.Length);
                throw;
            }
        }

        public bool Healthy { get { lock (sync) { return healthy && !disposed; } } }
        public bool WriteBlocked { get { lock (sync) { return writeBlocked || !healthy || disposed; } } }
        public bool TailTruncated { get { lock (sync) { return tailTruncated; } } }
        public string FailureCode { get { lock (sync) { return failureCode; } } }

        public string Lookup(string idempotencyKey, string requestHash, out Dictionary<string, object> prior)
        {
            lock (sync)
            {
                EnsureUsable();
                Identifier(idempotencyKey, 256);
                Hash(requestHash, false);
                prior = null;
                Entry entry;
                if (!entries.TryGetValue(idempotencyKey, out entry)) return "NEW";
                if (!String.Equals(entry.RequestHash, requestHash, StringComparison.Ordinal)) return "CONFLICT";
                if (entry.State == "COMMITTED")
                {
                    prior = Copy(entry.Metadata);
                    return "COMMITTED";
                }
                // Interrupted reads have no effect and may be re-executed.
                return tailTruncated || entry.Effect == "write" ? "UNKNOWN_OUTCOME" : "NEW";
            }
        }

        public void Record(RequestContext context, string effect, string state, Dictionary<string, object> metadata)
        {
            lock (sync)
            {
                EnsureUsable();
                if (tailTruncated) throw new WindowsHostFault("JOURNAL_RECOVERY_REQUIRED");
                if (effect == "write" && writeBlocked) throw new WindowsHostFault("UNKNOWN_OUTCOME");
                Entry current = null;
                if (context != null && context.IdempotencyKey != null)
                    entries.TryGetValue(context.IdempotencyKey, out current);
                bool uncertainCommit = effect == "write" && state == "COMMITTED" &&
                    current != null && current.Effect == "write" && current.State == "COMMITTING";
                Dictionary<string, object> record;
                byte[] payload;
                try
                {
                    if (context == null) throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
                    Identifier(context.RequestId, 256);
                    Identifier(context.IdempotencyKey, 256);
                    Hash(context.RequestHash, false);
                    Identifier(context.Operation, 128);
                    Effect(effect);
                    State(state);
                    Dictionary<string, object> safeMetadata = ValidateMetadata(metadata, state);
                    CheckTransition(current, context.RequestId, context.RequestHash, context.Operation, effect, state, safeMetadata);
                    string now = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                    string started = current == null ? null : current.StartedAt;
                    if (state == "EXECUTING" && effect == "read") started = null;
                    if (started == null) started = MetadataTimestamp(safeMetadata, "started_at") ?? now;
                    string finished = state == "COMMITTED" ? MetadataTimestamp(safeMetadata, "finished_at") ?? now : null;
                    record = new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        { "version", 1 }, { "sequence", sequence + 1 },
                        { "previous_sha256", previousHash }, { "timestamp", now },
                        { "request_id", context.RequestId }, { "idempotency_key", context.IdempotencyKey },
                        { "request_hash", context.RequestHash }, { "operation", context.Operation },
                        { "effect", effect }, { "state", state },
                        { "started_at", started }, { "finished_at", finished }, { "metadata", safeMetadata }
                    };
                    payload = StrictJson.Bytes(record);
                    if (payload.Length == 0 || payload.Length > MaximumFrameBytes - MacBytes)
                        throw new WindowsHostFault("JOURNAL_FRAME_TOO_LARGE");
                    if (sequence >= MaximumRecords || file.Length + 4L + payload.Length + MacBytes > MaximumFileBytes)
                        throw new WindowsHostFault("JOURNAL_FULL");
                }
                catch
                {
                    if (uncertainCommit)
                    {
                        writeBlocked = true;
                        failureCode = "UNKNOWN_OUTCOME";
                        throw new WindowsHostFault("UNKNOWN_OUTCOME");
                    }
                    throw;
                }
                byte[] mac = Wire.Hmac(journalKey, Wire.Tlv(RecordDomain, payload));
                if (mac.Length != MacBytes) throw new WindowsHostFault("JOURNAL_AUTHENTICATION_FAILED");
                byte[] body = Join(payload, mac);
                byte[] length = LengthBytes(body.Length);
                try
                {
                    file.Position = file.Length;
                    file.Write(length, 0, length.Length);
                    file.Write(body, 0, body.Length);
                    file.Flush();
                    if (!FlushFileBuffers(file.SafeFileHandle))
                        throw new WindowsHostFault("JOURNAL_FLUSH_FAILED");
                    Apply(record);
                    previousHash = Wire.Hash(body);
                    sequence++;
                }
                catch
                {
                    Unhealthy("JOURNAL_APPEND_FAILED");
                    throw new WindowsHostFault(effect == "write" ? "UNKNOWN_OUTCOME" : "JOURNAL_UNHEALTHY");
                }
            }
        }

        private void Load()
        {
            if (file.Length > MaximumFileBytes)
            {
                Unhealthy("JOURNAL_TOO_LARGE");
                return;
            }
            file.Position = 0;
            byte[] prefix = new byte[4];
            while (file.Position < file.Length)
            {
                int prefixRead = ReadAvailable(prefix);
                if (prefixRead != prefix.Length) { Truncated(); break; }
                long length = ((long)prefix[0] << 24) | ((long)prefix[1] << 16) |
                    ((long)prefix[2] << 8) | prefix[3];
                if (length <= MacBytes || length > MaximumFrameBytes || sequence >= MaximumRecords)
                {
                    Unhealthy("JOURNAL_INVALID_FRAME");
                    break;
                }
                byte[] body = new byte[(int)length];
                if (ReadAvailable(body) != body.Length) { Truncated(); break; }
                byte[] payload = new byte[body.Length - MacBytes];
                byte[] suppliedMac = new byte[MacBytes];
                Buffer.BlockCopy(body, 0, payload, 0, payload.Length);
                Buffer.BlockCopy(body, payload.Length, suppliedMac, 0, MacBytes);
                byte[] expectedMac = Wire.Hmac(journalKey, Wire.Tlv(RecordDomain, payload));
                if (!Wire.FixedEquals(suppliedMac, expectedMac))
                {
                    Unhealthy("JOURNAL_AUTHENTICATION_FAILED");
                    break;
                }
                try
                {
                    Dictionary<string, object> record = StrictJson.Parse(payload);
                    ValidateRecord(record);
                    Apply(record);
                    previousHash = Wire.Hash(body);
                    sequence++;
                }
                catch
                {
                    Unhealthy("JOURNAL_INVALID_RECORD");
                    break;
                }
            }
            if (healthy)
            {
                foreach (Entry entry in entries.Values)
                {
                    if (entry.Effect == "write" && entry.State != "COMMITTED")
                    {
                        writeBlocked = true;
                        if (failureCode == null) failureCode = "UNKNOWN_OUTCOME";
                    }
                }
            }
        }

        private void ValidateRecord(Dictionary<string, object> record)
        {
            if (record == null || record.Count != RecordFields.Count)
                throw new WindowsHostFault("JOURNAL_INVALID_RECORD");
            foreach (string field in RecordFields)
                if (!record.ContainsKey(field)) throw new WindowsHostFault("JOURNAL_INVALID_RECORD");
            if (Integer(record["version"]) != 1 || Integer(record["sequence"]) != sequence + 1 ||
                !String.Equals(Text(record["previous_sha256"], 64), previousHash, StringComparison.Ordinal))
                throw new WindowsHostFault("JOURNAL_CHAIN_MISMATCH");
            Timestamp(record["timestamp"], false);
            string requestId = Text(record["request_id"], 256);
            string key = Text(record["idempotency_key"], 256);
            string requestHash = Text(record["request_hash"], 64);
            string operation = Text(record["operation"], 128);
            string effect = Text(record["effect"], 16);
            string state = Text(record["state"], 16);
            Identifier(requestId, 256); Identifier(key, 256); Identifier(operation, 128);
            Hash(requestHash, false); Effect(effect); State(state);
            Timestamp(record["started_at"], false);
            Timestamp(record["finished_at"], state != "COMMITTED");
            if (state != "COMMITTED" && record["finished_at"] != null)
                throw new WindowsHostFault("JOURNAL_INVALID_RECORD");
            Dictionary<string, object> metadata = record["metadata"] as Dictionary<string, object>;
            Dictionary<string, object> safe = ValidateMetadata(metadata, state);
            Entry current;
            entries.TryGetValue(key, out current);
            CheckTransition(current, requestId, requestHash, operation, effect, state, safe);
        }

        private void Apply(Dictionary<string, object> record)
        {
            string key = (string)record["idempotency_key"];
            entries[key] = new Entry
            {
                RequestId = (string)record["request_id"], RequestHash = (string)record["request_hash"],
                Operation = (string)record["operation"], Effect = (string)record["effect"],
                State = (string)record["state"], StartedAt = (string)record["started_at"],
                Metadata = Copy((Dictionary<string, object>)record["metadata"])
            };
        }

        private static void CheckTransition(Entry current, string requestId, string hash, string operation,
            string effect, string state, Dictionary<string, object> metadata)
        {
            if (current != null)
            {
                if (!String.Equals(current.RequestHash, hash, StringComparison.Ordinal) ||
                    !String.Equals(current.Operation, operation, StringComparison.Ordinal) || current.Effect != effect)
                    throw new WindowsHostFault("IDEMPOTENCY_CONFLICT");
                if (current.State == "COMMITTED") throw new WindowsHostFault("JOURNAL_ALREADY_COMMITTED");
                if (current.RequestId != requestId && !(effect == "read" && state == "EXECUTING"))
                    throw new WindowsHostFault("JOURNAL_STATE_CONFLICT");
            }
            if (state == "EXECUTING")
            {
                if (current != null && !(effect == "read" && current.State == "EXECUTING"))
                    throw new WindowsHostFault("JOURNAL_STATE_CONFLICT");
                return;
            }
            if (state == "COMMITTING")
            {
                if (effect != "write" || current == null || current.State != "EXECUTING")
                    throw new WindowsHostFault("JOURNAL_STATE_CONFLICT");
                return;
            }
            string status = (string)metadata["status"];
            if (effect == "write" && status == "succeeded" &&
                (current == null || current.State != "COMMITTING" || !(bool)metadata["execution_started"]))
                throw new WindowsHostFault("JOURNAL_STATE_CONFLICT");
        }

        private static Dictionary<string, object> ValidateMetadata(Dictionary<string, object> metadata, string state)
        {
            if (metadata == null) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            Dictionary<string, object> safe = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, object> item in metadata)
            {
                if (!MetadataFields.Contains(item.Key)) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                object value = item.Value;
                switch (item.Key)
                {
                    case "execution_started": case "temp_same_parent": case "flushed":
                        if (!(value is bool)) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        break;
                    case "byte_count":
                        value = Integer(value);
                        if ((long)value < 0) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        break;
                    case "sha256": case "previous_sha256": case "snapshot_digest": case "evidence_digest":
                        Hash(value as string, value == null);
                        break;
                    case "started_at": case "finished_at":
                        Timestamp(value, value == null);
                        break;
                    case "status":
                        string status = Text(value, 16);
                        if (status != "succeeded" && status != "rejected" && status != "failed" &&
                            status != "cancelled" && status != "timed_out")
                            throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        break;
                    case "error_code":
                        if (value != null) Identifier(Text(value, 96), 96);
                        break;
                    case "root_id":
                        Identifier(Text(value, 128), 128);
                        break;
                    case "relative_path":
                        string relative = Text(value, 2048);
                        if (relative[0] == '\\' || relative[0] == '/' || relative.IndexOf(':') >= 0)
                            throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        foreach (string component in relative.Replace('/', '\\').Split('\\'))
                            if (component == "..") throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        break;
                    case "volume_serial": case "file_id": case "parent_file_id":
                        if (value is string) Identifier(Text(value, 128), 128);
                        else
                        {
                            value = Integer(value);
                            if ((long)value < 0) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                        }
                        break;
                    default:
                        throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                }
                safe.Add(item.Key, value);
            }
            if (state == "COMMITTED" && (!safe.ContainsKey("status") || !safe.ContainsKey("execution_started")))
                throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            return safe;
        }

        private static string MetadataTimestamp(Dictionary<string, object> metadata, string field)
        {
            object value;
            return metadata.TryGetValue(field, out value) ? value as string : null;
        }

        private static void Timestamp(object value, bool nullable)
        {
            if (value == null && nullable) return;
            string text = Text(value, 64);
            DateTime parsed;
            if (!DateTime.TryParseExact(text, "o", CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind, out parsed) || parsed.Kind != DateTimeKind.Utc)
                throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
        }

        private static void Hash(string hash, bool nullable)
        {
            if (hash == null && nullable) return;
            if (hash == null || hash.Length != 64) throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
            foreach (char c in hash)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                    throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
        }

        private static string Text(object value, int maximum)
        {
            string text = value as string;
            if (String.IsNullOrEmpty(text) || text.Length > maximum)
                throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (Char.IsControl(c)) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                if (Char.IsHighSurrogate(c))
                {
                    if (++i >= text.Length || !Char.IsLowSurrogate(text[i]))
                        throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                }
                else if (Char.IsLowSurrogate(c)) throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            }
            return text;
        }

        private static void Identifier(string text, int maximum)
        {
            Text(text, maximum);
            foreach (char c in text)
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_' || c == '.' || c == ':'))
                    throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
        }

        private static long Integer(object value)
        {
            if (value == null || value is bool || value is string)
                throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            TypeCode code = Type.GetTypeCode(value.GetType());
            if (code != TypeCode.Byte && code != TypeCode.SByte && code != TypeCode.Int16 && code != TypeCode.UInt16 &&
                code != TypeCode.Int32 && code != TypeCode.UInt32 && code != TypeCode.Int64 && code != TypeCode.UInt64 &&
                code != TypeCode.Single && code != TypeCode.Double && code != TypeCode.Decimal)
                throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
            try
            {
                decimal number = Convert.ToDecimal(value, CultureInfo.InvariantCulture);
                if (Decimal.Truncate(number) != number || number < Int64.MinValue || number > Int64.MaxValue)
                    throw new WindowsHostFault("INVALID_JOURNAL_METADATA");
                return Decimal.ToInt64(number);
            }
            catch (WindowsHostFault) { throw; }
            catch { throw new WindowsHostFault("INVALID_JOURNAL_METADATA"); }
        }

        private static void Effect(string effect)
        {
            if (effect != "read" && effect != "write") throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
        }

        private static void State(string state)
        {
            if (state != "EXECUTING" && state != "COMMITTING" && state != "COMMITTED")
                throw new WindowsHostFault("INVALID_JOURNAL_ARGUMENT");
        }

        private int ReadAvailable(byte[] buffer)
        {
            int read = 0;
            while (read < buffer.Length)
            {
                int count = file.Read(buffer, read, buffer.Length - read);
                if (count == 0) break;
                read += count;
            }
            return read;
        }

        private static byte[] Join(byte[] left, byte[] right)
        {
            byte[] bytes = new byte[left.Length + right.Length];
            Buffer.BlockCopy(left, 0, bytes, 0, left.Length);
            Buffer.BlockCopy(right, 0, bytes, left.Length, right.Length);
            return bytes;
        }

        private static byte[] LengthBytes(int length)
        {
            return new byte[] { (byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length };
        }

        private static Dictionary<string, object> Copy(Dictionary<string, object> source)
        {
            return new Dictionary<string, object>(source, StringComparer.Ordinal);
        }

        private void EnsureUsable()
        {
            if (disposed) throw new ObjectDisposedException("Journal");
            if (!healthy) throw new WindowsHostFault("JOURNAL_UNHEALTHY");
        }

        private void Truncated()
        {
            tailTruncated = true;
            writeBlocked = true;
            failureCode = "JOURNAL_RECOVERY_REQUIRED";
        }

        private void Unhealthy(string code)
        {
            healthy = false;
            writeBlocked = true;
            failureCode = code;
        }

        public void Dispose()
        {
            lock (sync)
            {
                if (disposed) return;
                disposed = true;
                if (file != null) file.Dispose();
                if (journalKey != null) Array.Clear(journalKey, 0, journalKey.Length);
            }
        }
    }
}
