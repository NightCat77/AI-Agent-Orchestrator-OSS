using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Aao.WindowsHost
{
    public static partial class HostTests
    {
        private static int journalAssertions;

        internal static int RunJournal(string isolatedDirectory)
        {
            journalAssertions = 0;
            string directory = Path.Combine(isolatedDirectory, "journal-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory, UserSecurity.DirectoryAcl());
            byte[] key = Wire.Random(32);
            try
            {
                JournalCompletedRestart(directory, key);
                JournalPendingWrite(directory, key, false);
                JournalPendingWrite(directory, key, true);
                JournalTruncatedPrefix(directory, key);
                JournalTruncatedBody(directory, key);
                JournalBadMac(directory, key, false);
                JournalBadMac(directory, key, true);
                JournalWrongKey(directory, key);
                JournalChainTamper(directory, key);
                JournalMetadataBoundary(directory, key);
                JournalCommitMetadataFailure(directory, key);
                JournalInterruptedRead(directory, key);
                JournalOversizedFrame(directory, key);
                JournalInvalidWriteTransition(directory, key);
                return journalAssertions;
            }
            finally { Array.Clear(key, 0, key.Length); }
        }

        private static void JournalCompletedRestart(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "completed.v1");
            RequestContext context = JournalContext("completed", "write_file_atomic");
            Dictionary<string, object> prior;
            int effects = 0;
            using (Journal journal = new Journal(path, key))
            {
                AssertJournal(journal.Healthy && !journal.WriteBlocked && !journal.TailTruncated, "fresh journal healthy");
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "NEW", "new request lookup");
                journal.Record(context, "write", "EXECUTING", JournalEmpty());
                journal.Record(context, "write", "COMMITTING", JournalEmpty());
                effects++;
                journal.Record(context, "write", "COMMITTED", JournalMetadata());
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "COMMITTED", "committed lookup");
                prior["sha256"] = new string('e', 64);
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "COMMITTED" &&
                    (string)prior["sha256"] == new string('a', 64), "cache returned as independent copy");
            }
            byte[] before = File.ReadAllBytes(path);
            using (Journal journal = new Journal(path, key))
            {
                AssertJournal(journal.Healthy && !journal.WriteBlocked, "restart verified complete chain");
                string status = journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior);
                if (status == "NEW") effects++;
                AssertJournal(status == "COMMITTED" && effects == 1, "restart does not repeat committed side effect");
                AssertJournal((string)prior["status"] == "succeeded" && (bool)prior["flushed"], "restart retains bounded result metadata");
                AssertJournal(journal.Lookup(context.IdempotencyKey, new string('b', 64), out prior) == "CONFLICT", "changed application hash conflicts");
                AssertJournalFault(delegate { journal.Record(context, "write", "EXECUTING", JournalEmpty()); },
                    "JOURNAL_ALREADY_COMMITTED", "completed entry immutable");
            }
            AssertJournal(JournalEqual(before, File.ReadAllBytes(path)), "lookup and restart do not mutate completed journal");
            UserSecurity.VerifyPrivateFile(path);
            AssertJournal(true, "journal file uses current-user-only ACL");
        }

        private static void JournalPendingWrite(string directory, byte[] key, bool committing)
        {
            string label = committing ? "pending-committing" : "pending-executing";
            string path = Path.Combine(directory, label + ".v1");
            RequestContext context = JournalContext(label, "write_file_atomic");
            using (Journal journal = new Journal(path, key))
            {
                journal.Record(context, "write", "EXECUTING", JournalEmpty());
                if (committing) journal.Record(context, "write", "COMMITTING", JournalEmpty());
            }
            byte[] before = File.ReadAllBytes(path);
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior;
                AssertJournal(journal.Healthy && journal.WriteBlocked && !journal.TailTruncated, label + " blocks writes after restart");
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "UNKNOWN_OUTCOME" && prior == null,
                    label + " is not a successful replay");
                AssertJournalFault(delegate { journal.Record(JournalContext(label + "-other", "write_file_atomic"), "write", "EXECUTING", JournalEmpty()); },
                    "UNKNOWN_OUTCOME", label + " prevents blind retry and new writes");
            }
            AssertJournal(JournalEqual(before, File.ReadAllBytes(path)), label + " startup preserves unresolved evidence");
        }

        private static void JournalTruncatedPrefix(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "truncated-prefix.v1");
            RequestContext completed = JournalContext("tail-completed", "write_file_atomic");
            RequestContext pendingRead = JournalContext("tail-read", "read_file");
            using (Journal journal = new Journal(path, key))
            {
                JournalCommit(journal, completed);
                journal.Record(pendingRead, "read", "EXECUTING", JournalEmpty());
            }
            JournalAppend(path, new byte[] { 0, 0 });
            JournalAssertTail(path, key, completed, pendingRead);
        }

        private static void JournalTruncatedBody(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "truncated-body.v1");
            RequestContext completed = JournalContext("body-completed", "write_file_atomic");
            using (Journal journal = new Journal(path, key)) JournalCommit(journal, completed);
            JournalAppend(path, new byte[] { 0, 0, 0, 128, 123, 34, 120 });
            JournalAssertTail(path, key, completed, null);
        }

        private static void JournalAssertTail(string path, byte[] key, RequestContext completed, RequestContext pendingRead)
        {
            byte[] before = File.ReadAllBytes(path);
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior;
                AssertJournal(journal.Healthy && journal.WriteBlocked && journal.TailTruncated &&
                    journal.FailureCode == "JOURNAL_RECOVERY_REQUIRED", "truncated tail explicitly requires recovery");
                AssertJournal(journal.Lookup(completed.IdempotencyKey, completed.RequestHash, out prior) == "COMMITTED",
                    "authenticated prefix committed cache remains available");
                if (pendingRead != null)
                    AssertJournal(journal.Lookup(pendingRead.IdempotencyKey, pendingRead.RequestHash, out prior) == "UNKNOWN_OUTCOME",
                        "truncated tail never infers an unfinished read outcome");
                AssertJournalFault(delegate { journal.Record(JournalContext("tail-new-write", "write_file_atomic"), "write", "EXECUTING", JournalEmpty()); },
                    "JOURNAL_RECOVERY_REQUIRED", "truncated tail denies new write append");
                AssertJournalFault(delegate { journal.Record(JournalContext("tail-new-read", "read_file"), "read", "EXECUTING", JournalEmpty()); },
                    "JOURNAL_RECOVERY_REQUIRED", "truncated tail denies new read append");
            }
            AssertJournal(JournalEqual(before, File.ReadAllBytes(path)), "truncated journal preserved byte-for-byte");
        }

        private static void JournalBadMac(string directory, byte[] key, bool interior)
        {
            string path = Path.Combine(directory, interior ? "interior-mac.v1" : "final-mac.v1");
            RequestContext context = JournalContext(interior ? "interior" : "final", "write_file_atomic");
            using (Journal journal = new Journal(path, key)) JournalCommit(journal, context);
            byte[] bytes = File.ReadAllBytes(path);
            int position = interior ? 4 + JournalFrameLength(bytes, 0) - 1 : bytes.Length - 1;
            bytes[position] ^= 1;
            File.WriteAllBytes(path, bytes);
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior = null;
                AssertJournal(!journal.Healthy && journal.WriteBlocked && !journal.TailTruncated, "complete bad HMAC fails closed");
                AssertJournalFault(delegate { journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior); },
                    "JOURNAL_UNHEALTHY", "bad HMAC cannot supply successful cache result");
                AssertJournalFault(delegate { journal.Record(context, "read", "EXECUTING", JournalEmpty()); },
                    "JOURNAL_UNHEALTHY", "bad HMAC forbids append");
            }
            AssertJournal(JournalEqual(bytes, File.ReadAllBytes(path)), "corrupt HMAC evidence never overwritten");
        }

        private static void JournalWrongKey(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "wrong-key.v1");
            using (Journal journal = new Journal(path, key)) JournalCommit(journal, JournalContext("wrong-key", "write_file_atomic"));
            byte[] different = (byte[])key.Clone();
            different[0] ^= 1;
            try
            {
                using (Journal journal = new Journal(path, different))
                    AssertJournal(!journal.Healthy && journal.FailureCode == "JOURNAL_AUTHENTICATION_FAILED", "journal authenticated with derived key");
            }
            finally { Array.Clear(different, 0, different.Length); }
        }

        private static void JournalChainTamper(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "chain.v1");
            using (Journal journal = new Journal(path, key)) JournalCommit(journal, JournalContext("chain", "write_file_atomic"));
            byte[] original = File.ReadAllBytes(path);
            int offset = 0;
            while (offset + 4 + JournalFrameLength(original, offset) < original.Length)
                offset += 4 + JournalFrameLength(original, offset);
            int length = JournalFrameLength(original, offset);
            byte[] payload = new byte[length - 32];
            Buffer.BlockCopy(original, offset + 4, payload, 0, payload.Length);
            Dictionary<string, object> record = StrictJson.Parse(payload);
            record["previous_sha256"] = new string('f', 64);
            byte[] changed = StrictJson.Bytes(record);
            AssertJournal(changed.Length == payload.Length, "chain tamper fixture keeps complete frame");
            byte[] derived = Wire.Hmac(key, Encoding.UTF8.GetBytes("AAO.WindowsHost.Journal.Key.v1"));
            byte[] mac = Wire.Hmac(derived, Wire.Tlv(Encoding.UTF8.GetBytes("AAO.WindowsHost.Journal.Record.v1"), changed));
            Array.Clear(derived, 0, derived.Length);
            Buffer.BlockCopy(changed, 0, original, offset + 4, changed.Length);
            Buffer.BlockCopy(mac, 0, original, offset + 4 + changed.Length, mac.Length);
            File.WriteAllBytes(path, original);
            using (Journal journal = new Journal(path, key))
                AssertJournal(!journal.Healthy && journal.WriteBlocked, "valid record MAC cannot bypass previous-hash chain");
            AssertJournal(JournalEqual(original, File.ReadAllBytes(path)), "chain corruption not repaired automatically");
        }

        private static void JournalMetadataBoundary(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "metadata.v1");
            const string sentinel = "test-sentinel-never-store-raw-content";
            RequestContext context = JournalContext("metadata", "write_file_atomic");
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> invalid = JournalEmpty();
                invalid.Add("content", sentinel);
                AssertJournalFault(delegate { journal.Record(context, "write", "EXECUTING", invalid); },
                    "INVALID_JOURNAL_METADATA", "raw content field prohibited");
                invalid = JournalEmpty();
                invalid.Add("error_code", new Dictionary<string, object>());
                AssertJournalFault(delegate { journal.Record(context, "write", "EXECUTING", invalid); },
                    "INVALID_JOURNAL_METADATA", "nested metadata prohibited");
                invalid = JournalEmpty();
                invalid.Add("relative_path", new string('x', 2049));
                AssertJournalFault(delegate { journal.Record(context, "write", "EXECUTING", invalid); },
                    "INVALID_JOURNAL_METADATA", "metadata string bounded");
                invalid = JournalEmpty();
                invalid.Add("relative_path", "../escape");
                AssertJournalFault(delegate { journal.Record(context, "write", "EXECUTING", invalid); },
                    "INVALID_JOURNAL_METADATA", "metadata relative path cannot encode traversal");
                journal.Record(context, "write", "EXECUTING", JournalEmpty());
                AssertJournal(journal.Healthy && !journal.WriteBlocked, "invalid pre-execution metadata leaves valid journal usable");
            }
            AssertJournal(!Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains(sentinel), "invalid content never persisted");
        }

        private static void JournalCommitMetadataFailure(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "unknown-commit.v1");
            RequestContext context = JournalContext("unknown-commit", "write_file_atomic");
            using (Journal journal = new Journal(path, key))
            {
                journal.Record(context, "write", "EXECUTING", JournalEmpty());
                journal.Record(context, "write", "COMMITTING", JournalEmpty());
                Dictionary<string, object> invalid = JournalMetadata();
                invalid.Add("raw_response", "must-not-persist");
                AssertJournalFault(delegate { journal.Record(context, "write", "COMMITTED", invalid); },
                    "UNKNOWN_OUTCOME", "invalid metadata after commit intent preserves uncertainty");
                AssertJournal(journal.WriteBlocked && journal.Healthy, "unknown commit blocks further writes");
            }
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior;
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "UNKNOWN_OUTCOME" && journal.WriteBlocked,
                    "unknown commit survives restart");
            }
        }

        private static void JournalInterruptedRead(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "interrupted-read.v1");
            RequestContext context = JournalContext("interrupted-read", "read_file");
            using (Journal journal = new Journal(path, key)) journal.Record(context, "read", "EXECUTING", JournalEmpty());
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior;
                AssertJournal(journal.Healthy && !journal.WriteBlocked &&
                    journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "NEW", "interrupted read can rerun safely");
                context.RequestId = "replacement-read-request";
                journal.Record(context, "read", "EXECUTING", JournalEmpty());
                journal.Record(context, "read", "COMMITTED", JournalMetadata());
            }
            using (Journal journal = new Journal(path, key))
            {
                Dictionary<string, object> prior;
                AssertJournal(journal.Healthy && journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "COMMITTED",
                    "recovered read has durable terminal metadata");
            }
        }

        private static void JournalOversizedFrame(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "oversized-frame.v1");
            using (Journal journal = new Journal(path, key)) { }
            int length = Journal.MaximumFrameBytes + 1;
            JournalAppend(path, new byte[] { (byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length });
            using (Journal journal = new Journal(path, key))
                AssertJournal(!journal.Healthy && journal.WriteBlocked && !journal.TailTruncated, "oversized advertised frame rejected before allocation");
        }

        private static void JournalInvalidWriteTransition(string directory, byte[] key)
        {
            string path = Path.Combine(directory, "invalid-transition.v1");
            RequestContext context = JournalContext("invalid-transition", "write_file_atomic");
            using (Journal journal = new Journal(path, key))
            {
                AssertJournalFault(delegate { journal.Record(context, "write", "COMMITTED", JournalMetadata()); },
                    "JOURNAL_STATE_CONFLICT", "successful write needs durable commit intent");
                AssertJournalFault(delegate { journal.Record(context, "write", "COMMITTING", JournalEmpty()); },
                    "JOURNAL_STATE_CONFLICT", "commit intent needs execution intent");
                Dictionary<string, object> rejected = JournalMetadata();
                rejected["status"] = "rejected";
                rejected["execution_started"] = false;
                journal.Record(context, "write", "COMMITTED", rejected);
                Dictionary<string, object> prior;
                AssertJournal(journal.Lookup(context.IdempotencyKey, context.RequestHash, out prior) == "COMMITTED" &&
                    (string)prior["status"] == "rejected" && !(bool)prior["execution_started"], "durable rejected result cannot look succeeded");
            }
        }

        private static RequestContext JournalContext(string key, string operation)
        {
            return new RequestContext
            {
                RequestId = "request-" + key, IdempotencyKey = key,
                RequestHash = new string('c', 64), Operation = operation
            };
        }

        private static Dictionary<string, object> JournalEmpty()
        {
            return new Dictionary<string, object>(StringComparer.Ordinal);
        }

        private static Dictionary<string, object> JournalMetadata()
        {
            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                { "status", "succeeded" }, { "execution_started", true },
                { "sha256", new string('a', 64) }, { "previous_sha256", null },
                { "byte_count", 4L }, { "root_id", "test-root" }, { "relative_path", "test.txt" },
                { "evidence_digest", new string('d', 64) }, { "flushed", true }, { "temp_same_parent", true }
            };
        }

        private static void JournalCommit(Journal journal, RequestContext context)
        {
            journal.Record(context, "write", "EXECUTING", JournalEmpty());
            journal.Record(context, "write", "COMMITTING", JournalEmpty());
            journal.Record(context, "write", "COMMITTED", JournalMetadata());
        }

        private static void JournalAppend(string path, byte[] bytes)
        {
            using (FileStream stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
        }

        private static int JournalFrameLength(byte[] bytes, int offset)
        {
            return ((int)bytes[offset] << 24) | ((int)bytes[offset + 1] << 16) |
                ((int)bytes[offset + 2] << 8) | bytes[offset + 3];
        }

        private static bool JournalEqual(byte[] left, byte[] right)
        {
            if (left.Length != right.Length) return false;
            for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
            return true;
        }

        private static void AssertJournal(bool condition, string label)
        {
            if (!condition) throw new InvalidOperationException("Journal assertion failed: " + label);
            journalAssertions++;
        }

        private static void AssertJournalFault(Action action, string expected, string label)
        {
            try { action(); }
            catch (WindowsHostFault error)
            {
                AssertJournal(error.Message == expected, label + " returned " + error.Message);
                return;
            }
            throw new InvalidOperationException("Journal expected rejection: " + label);
        }
    }
}
