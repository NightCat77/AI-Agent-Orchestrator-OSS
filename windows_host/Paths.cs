using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Aao.WindowsHost
{
    // Grants are host policy, never model-supplied absolute paths. A write grant
    // permits the internal previous-hash check without exposing file contents.
    public sealed class RootGrant
    {
        public readonly string RootId;
        public readonly string RootPath;
        public readonly bool ReadAllowed;
        public readonly bool WriteAllowed;

        public RootGrant(string rootId, string rootPath, bool readAllowed, bool writeAllowed)
        {
            RootId = rootId;
            RootPath = rootPath;
            ReadAllowed = readAllowed;
            WriteAllowed = writeAllowed;
        }
    }

    internal static class PathNative
    {
        internal const uint ReadData = 0x80000000;
        internal const uint WriteData = 0x40000000;
        internal const uint DeleteAccess = 0x00010000;
        internal const uint ReadAttributes = 0x00000080;
        internal const uint DirectoryPinAccess = 0x00000081;
        internal const uint ShareRead = 1;
        internal const uint ShareWrite = 2;
        internal const uint ShareDelete = 4;
        internal const uint CreateNew = 1;
        internal const uint OpenExisting = 3;
        internal const uint BackupSemantics = 0x02000000;
        internal const uint OpenReparsePoint = 0x00200000;
        internal const uint WriteThrough = 0x80000000;
        internal const uint DirectoryAttribute = 0x10;
        internal const uint ReparseAttribute = 0x400;
        internal const int FileIdInfo = 18;
        internal const int FileRenameInfo = 3;
        internal const int FileDispositionInfo = 4;

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileTime
        {
            internal uint Low;
            internal uint High;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct HandleInformation
        {
            internal uint Attributes;
            internal FileTime Created;
            internal FileTime Accessed;
            internal FileTime Modified;
            internal uint VolumeSerial;
            internal uint SizeHigh;
            internal uint SizeLow;
            internal uint Links;
            internal uint IndexHigh;
            internal uint IndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileIdentity
        {
            internal ulong VolumeSerial;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            internal byte[] FileId;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RenameHeader
        {
            [MarshalAs(UnmanagedType.U1)]
            internal bool ReplaceIfExists;
            internal IntPtr RootDirectory;
            internal uint FileNameLength;
            internal char FileName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RenameExHeader
        {
            internal uint Flags;
            internal IntPtr RootDirectory;
            internal uint FileNameLength;
            internal ushort FileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string name, uint access,
            uint share, IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandle(SafeFileHandle handle,
            out HandleInformation information);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,
            int informationClass, out FileIdentity information, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,
            StringBuilder path, uint capacity, uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadFile(SafeFileHandle handle, byte[] buffer,
            uint bytes, out uint read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool WriteFile(SafeFileHandle handle, byte[] buffer,
            uint bytes, out uint written, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool FlushFileBuffers(SafeFileHandle handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetFilePointerEx(SafeFileHandle handle,
            long distance, out long position, uint method);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle,
            int informationClass, IntPtr information, uint size);

        internal static void Rename(SafeFileHandle file, string absoluteDestination, bool replace)
        {
            if (replace) { RenameExisting(file, absoluteDestination); return; }
            byte[] encoded = Encoding.Unicode.GetBytes(absoluteDestination);
            int rootOffset = (int)Marshal.OffsetOf(typeof(RenameHeader), "RootDirectory");
            int lengthOffset = (int)Marshal.OffsetOf(typeof(RenameHeader), "FileNameLength");
            int nameOffset = (int)Marshal.OffsetOf(typeof(RenameHeader), "FileName");
            int size = checked(nameOffset + encoded.Length);
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(new byte[size], 0, buffer, size);
                Marshal.WriteByte(buffer, 0, replace ? (byte)1 : (byte)0);
                Marshal.WriteIntPtr(buffer, rootOffset, IntPtr.Zero);
                Marshal.WriteInt32(buffer, lengthOffset, encoded.Length);
                Marshal.Copy(encoded, 0, IntPtr.Add(buffer, nameOffset), encoded.Length);
                if (!SetFileInformationByHandle(file, FileRenameInfo, buffer, (uint)size))
                {
                    int error = Marshal.GetLastWin32Error();
                    WindowsHostFault fault = new WindowsHostFault("PATH_IO");
                    fault.Data["win32_error"] = error;
                    throw fault;
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        // The documented Ex/POSIX form permits replacement while our verified
        // READ/share-delete old-target handles remain attached to the old object.
        private static void RenameExisting(SafeFileHandle file, string absoluteDestination)
        {
            byte[] encoded = Encoding.Unicode.GetBytes(absoluteDestination);
            int rootOffset = (int)Marshal.OffsetOf(typeof(RenameExHeader), "RootDirectory");
            int lengthOffset = (int)Marshal.OffsetOf(typeof(RenameExHeader), "FileNameLength");
            int nameOffset = (int)Marshal.OffsetOf(typeof(RenameExHeader), "FileName");
            int size = checked(nameOffset + encoded.Length);
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(new byte[size], 0, buffer, size);
                Marshal.WriteInt32(buffer, 0, 3); // REPLACE_IF_EXISTS | POSIX_SEMANTICS
                Marshal.WriteIntPtr(buffer, rootOffset, IntPtr.Zero);
                Marshal.WriteInt32(buffer, lengthOffset, encoded.Length);
                Marshal.Copy(encoded, 0, IntPtr.Add(buffer, nameOffset), encoded.Length);
                if (!SetFileInformationByHandle(file, 22, buffer, (uint)size))
                {
                    int error = Marshal.GetLastWin32Error();
                    WindowsHostFault fault = new WindowsHostFault("PATH_IO");
                    fault.Data["win32_error"] = error;
                    throw fault;
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        internal static bool TryDeleteOwnedHandle(SafeFileHandle file)
        {
            IntPtr buffer = Marshal.AllocHGlobal(1);
            try
            {
                Marshal.WriteByte(buffer, 1);
                return SetFileInformationByHandle(file, FileDispositionInfo, buffer, 1);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        internal static WindowsHostFault NativeFault(string operation)
        {
            // Win32 error numbers are safe diagnostics; native error messages can
            // include user paths and therefore are deliberately not propagated.
            WindowsHostFault fault = new WindowsHostFault("PATH_IO");
            fault.Data["redacted_diagnostic"] = operation + " rejected";
            fault.Data["win32_error"] = Marshal.GetLastWin32Error();
            return fault;
        }
    }

    // The threat boundary excludes a hostile process already executing as the
    // same Windows user. It nevertheless pins all ancestors and checks object
    // identities rather than relying on a lexical root-prefix comparison.
    public sealed class PathBoundary : IDisposable
    {
        public const int MaximumReadBytes = 1048576;
        public const long MaximumHashBytes = 67108864;
        public const int MaximumWriteBytes = 1048576;
        public const int MaximumRangeReadBytes = 8192;
        public const int MaximumDirectoryEntries = 128;

        private sealed class Pin : IDisposable
        {
            internal SafeFileHandle Handle;
            internal string AbsolutePath;
            internal string Identity;
            internal bool Directory;

            public void Dispose()
            {
                if (Handle != null) { Handle.Dispose(); Handle = null; }
            }
        }

        private sealed class PinnedRoot : IDisposable
        {
            internal RootGrant Grant;
            internal string Path;
            internal readonly List<Pin> Ancestors = new List<Pin>();
            public void Dispose() { foreach (Pin pin in Ancestors) pin.Dispose(); }
        }

        private sealed class ParentLease : IDisposable
        {
            internal PinnedRoot Root;
            internal string AbsolutePath;
            internal string RelativePath;
            internal string Leaf;
            internal readonly List<Pin> Children = new List<Pin>();
            internal Pin Parent
            {
                get { return Children.Count == 0 ? Root.Ancestors[Root.Ancestors.Count - 1] : Children[Children.Count - 1]; }
            }
            public void Dispose() { foreach (Pin pin in Children) pin.Dispose(); }
        }

        private readonly Dictionary<string, PinnedRoot> roots =
            new Dictionary<string, PinnedRoot>(StringComparer.Ordinal);
        private readonly object writeLock = new object();
        private bool disposed;

        public PathBoundary(IEnumerable<RootGrant> grants)
        {
            if (grants == null) throw Fault("ROOT_POLICY", "A root policy is required");
            try
            {
                foreach (RootGrant grant in grants)
                {
                    if (grant == null || !ValidRootId(grant.RootId) || roots.ContainsKey(grant.RootId) || roots.Count >= 16)
                        throw Fault("ROOT_POLICY", "Invalid or duplicate root grant");
                    if (!grant.ReadAllowed && !grant.WriteAllowed)
                        throw Fault("ROOT_POLICY", "A root grant must allow a declared effect");
                    PinnedRoot root = PinRoot(grant);
                    roots.Add(grant.RootId, root);
                }
            }
            catch { Dispose(); throw; }
        }

        public byte[] ReadFile(string rootId, string relativePath, int maxBytes, Action check = null)
        {
            RunCheck(check);
            if (maxBytes < 0 || maxBytes > MaximumReadBytes)
                throw Fault("OUTPUT_LIMIT", "Read size exceeds the host limit");
            using (ParentLease parent = AcquireParent(rootId, relativePath, false))
            using (Pin file = OpenPin(parent.AbsolutePath, false, PathNative.ReadData, PathNative.ShareRead, false))
            {
                ValidateParents(parent);
                long size = FileSize(file.Handle);
                if (size > maxBytes) throw Fault("OUTPUT_LIMIT", "File exceeds the requested read limit");
                byte[] value = ReadExact(file.Handle, (int)size, check);
                ValidatePin(file);
                ValidateParents(parent);
                RunCheck(check);
                return value;
            }
        }

        public string HashFile(string rootId, string relativePath, long maxBytes, Action check = null)
        {
            RunCheck(check);
            if (maxBytes < 0 || maxBytes > MaximumHashBytes)
                throw Fault("OUTPUT_LIMIT", "Hash size exceeds the host limit");
            using (ParentLease parent = AcquireParent(rootId, relativePath, false))
            using (Pin file = OpenPin(parent.AbsolutePath, false, PathNative.ReadData, PathNative.ShareRead, false))
            {
                ValidateParents(parent);
                string value = HashHandle(file.Handle, maxBytes, check);
                ValidatePin(file);
                ValidateParents(parent);
                RunCheck(check);
                return value;
            }
        }

        public Dictionary<string, object> Stat(string rootId, string relativePath, Action check = null)
        {
            RunCheck(check);
            using (ParentLease parent = AcquireParent(rootId, relativePath, false, true))
            using (Pin file = OpenPin(parent.AbsolutePath, null, PathNative.ReadAttributes, PathNative.ShareRead, false))
            {
                ValidateParents(parent);
                PathNative.HandleInformation info = Information(file.Handle);
                ValidatePin(file);
                RunCheck(check);
                return new Dictionary<string, object> {
                    { "root_id", rootId }, { "relative_path", parent.RelativePath },
                    { "type", file.Directory ? "directory" : "file" },
                    { "size_bytes", file.Directory ? 0L : Size(info) },
                    { "file_identity", file.Identity },
                    { "last_write_filetime", (((ulong)info.Modified.High << 32) | info.Modified.Low).ToString(System.Globalization.CultureInfo.InvariantCulture) }
                };
            }
        }

        public Dictionary<string, object> ReadFileRange(string rootId, string relativePath,
            long offset, int maxBytes, string encoding, Action check = null)
        {
            RunCheck(check);
            if (offset < 0 || maxBytes < 1 || maxBytes > MaximumRangeReadBytes ||
                (encoding != "utf8" && encoding != "base64"))
                throw Fault("ARGUMENT_SCHEMA", "A valid bounded range and explicit encoding are required");
            using (ParentLease parent = AcquireParent(rootId, relativePath, false))
            using (Pin file = OpenPin(parent.AbsolutePath, false, PathNative.ReadData, PathNative.ShareRead, false))
            {
                ValidateParents(parent);
                long size = FileSize(file.Handle);
                int count = offset >= size ? 0 : (int)Math.Min((long)maxBytes, size - offset);
                byte[] bytes = count == 0 ? new byte[0] : ReadAt(file.Handle, offset, count, check);
                string text;
                if (encoding == "base64") text = Convert.ToBase64String(bytes);
                else
                {
                    try { text = new UTF8Encoding(false, true).GetString(bytes); }
                    catch (DecoderFallbackException) { throw Fault("ENCODING_INVALID", "The requested byte range is not complete UTF-8"); }
                }
                ValidatePin(file);
                ValidateParents(parent);
                if (FileSize(file.Handle) != size) throw Fault("PATH_CHANGED", "The opened file length changed");
                RunCheck(check);
                long end = checked(offset + count);
                bool truncated = end < size;
                return new Dictionary<string, object> {
                    { "root_id", rootId }, { "relative_path", parent.RelativePath },
                    { "encoding", encoding }, { "offset", offset }, { "size_bytes", size },
                    { "returned_bytes", count }, { "content", text },
                    { "range_sha256", Wire.Hash(bytes) }, { "file_identity", file.Identity },
                    { "truncated", truncated }, { "next_offset", truncated ? (object)end : null }
                };
            }
        }

        // This primitive is deliberately not a host/agent capability at the
        // protocol checkpoint. The caller must supply a durable journal callback.
        public Dictionary<string, object> WriteFileAtomic(string rootId, string relativePath,
            byte[] content, string expectedPreviousHash,
            Action<string, Dictionary<string, object>> transition, Action check = null)
        {
            // Serialize host-owned writes so two legitimate simultaneous
            // requests cannot both validate the same previous target identity.
            lock (writeLock)
                return WriteFileAtomicCore(rootId, relativePath, content, expectedPreviousHash, transition, check);
        }

        private Dictionary<string, object> WriteFileAtomicCore(string rootId, string relativePath,
            byte[] content, string expectedPreviousHash,
            Action<string, Dictionary<string, object>> transition, Action check)
        {
            RunCheck(check);
            if (content == null || content.Length > MaximumWriteBytes)
                throw Fault("INPUT_LIMIT", "Write content exceeds the host limit");
            if (transition == null) throw Fault("JOURNAL_REQUIRED", "A durable transition callback is required");
            if (expectedPreviousHash != null && !ValidHash(expectedPreviousHash))
                throw Fault("ARGUMENT_SCHEMA", "The expected hash must be a lowercase SHA-256 digest");
            // Copy trusted bytes before journaling to prevent a caller changing
            // the input buffer between its recorded digest and execution.
            byte[] bytes = (byte[])content.Clone();
            string contentHash = Wire.Hash(bytes);
            string started = Timestamp();
            using (ParentLease parent = AcquireParent(rootId, relativePath, true))
            {
                Pin previous = null;
                Pin current = null;
                Pin temporary = null;
                bool committing = false;
                bool renamed = false;
                string previousHash = null;
                string previousIdentity = null;
                string temporaryIdentity = null;
                try
                {
                    previous = OpenPin(parent.AbsolutePath, false, PathNative.ReadData,
                        PathNative.ShareRead | PathNative.ShareDelete, true);
                    if (previous == null)
                    {
                        if (expectedPreviousHash != null)
                            throw Fault("STALE_HASH", "The expected source file is absent");
                    }
                    else
                    {
                        if (expectedPreviousHash == null)
                            throw Fault("STALE_HASH", "An existing file requires its exact previous hash");
                        previousHash = HashHandle(previous.Handle, MaximumHashBytes, check);
                        previousIdentity = previous.Identity;
                        if (!String.Equals(previousHash, expectedPreviousHash, StringComparison.Ordinal))
                            throw Fault("STALE_HASH", "The previous source hash does not match");
                        ValidatePin(previous);
                    }
                    ValidateParents(parent);
                    RunCheck(check);
                    Dictionary<string, object> executing = WriteMetadata(parent, started, contentHash, bytes.Length);
                    executing.Add("previous_sha256", expectedPreviousHash);
                    if (previousIdentity != null) executing.Add("file_id", previousIdentity.Substring(17));
                    transition("EXECUTING", executing);

                    RunCheck(check);
                    temporary = CreateTemporary(parent);
                    temporaryIdentity = temporary.Identity;
                    WriteBytes(temporary.Handle, bytes, check);
                    RunCheck(check);
                    if (!PathNative.FlushFileBuffers(temporary.Handle))
                        throw PathNative.NativeFault("Flushing the temporary file");
                    if (!String.Equals(HashHandle(temporary.Handle, MaximumWriteBytes, check), contentHash, StringComparison.Ordinal))
                        throw Fault("PATH_CHANGED", "The flushed temporary content does not match");
                    ValidatePin(temporary);
                    ValidateParents(parent);

                    // A second handle is opened by the current target name. Both
                    // old handles deny write sharing and remain open through the
                    // handle-derived absolute rename. Delete sharing is required by the
                    // documented Win32 atomic replacement operation.
                    current = OpenPin(parent.AbsolutePath, false, PathNative.ReadData,
                        PathNative.ShareRead | PathNative.ShareDelete, true);
                    if (previous == null)
                    {
                        if (current != null) throw Fault("PATH_IDENTITY_CHANGED", "A create-new target appeared");
                    }
                    else
                    {
                        ValidatePin(previous);
                        if (current == null || !String.Equals(current.Identity, previousIdentity, StringComparison.Ordinal) ||
                            !String.Equals(HashHandle(current.Handle, MaximumHashBytes, check), previousHash, StringComparison.Ordinal))
                            throw Fault("PATH_IDENTITY_CHANGED", "The current target identity or hash changed");
                    }
                    // Win32 FileRenameInfo uses a NULL RootDirectory and an
                    // absolute destination. Only the verified live parent handle
                    // supplies its directory name; request text supplies no root.
                    ValidateParents(parent);
                    ValidatePin(parent.Parent);
                    string verifiedParent = FinalPath(parent.Parent.Handle);
                    if (!String.Equals(verifiedParent, parent.Parent.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                        throw Fault("PATH_IDENTITY_CHANGED", "The pinned destination parent changed");
                    ValidateSegment(parent.Leaf);
                    string absoluteDestination = Join(verifiedParent, parent.Leaf);
                    Dictionary<string, object> commit = WriteMetadata(parent, started, contentHash, bytes.Length);
                    commit.Add("previous_sha256", previousHash);
                    commit.Add("file_id", temporaryIdentity.Substring(17));
                    commit.Add("temp_same_parent", true);
                    commit.Add("flushed", true);
                    RunCheck(check);
                    committing = true;
                    try { transition("COMMITTING", commit); }
                    catch (WindowsHostFault stageFault)
                    {
                        // OperationControl throws these codes only before its
                        // atomic COMMITTING mark. Journal failure after that mark
                        // retains the existing UNKNOWN_OUTCOME semantics.
                        if (stageFault.Code == "OPERATION_CANCELLED" || stageFault.Code == "TIMED_OUT") committing = false;
                        throw;
                    }
                    ValidateParents(parent);
                    ValidatePin(temporary);
                    if (current != null) ValidatePin(current);
                    try
                    {
                        PathNative.Rename(temporary.Handle, absoluteDestination, previous != null);
                        renamed = true;
                    }
                    catch (WindowsHostFault renameFault)
                    {
                        // Preserve only the numeric native error, captured at
                        // the call boundary, in private test evidence.
                        object nativeError = renameFault.Data["win32_error"];
                        // The system call has returned. Closing old target
                        // handles now is permitted; never close them beforehand.
                        if (current != null) { current.Dispose(); current = null; }
                        if (previous != null) { previous.Dispose(); previous = null; }
                        if (KnownBeforeEffect(parent, previousIdentity, previousHash, temporary, temporaryIdentity, contentHash))
                        {
                            committing = false;
                            WindowsHostFault before = Fault("FAILED_BEFORE_EFFECT", "The atomic rename failed with the original target and temporary file proven unchanged");
                            if (nativeError is int) before.Data["win32_error"] = nativeError;
                            throw before;
                        }
                        WindowsHostFault unknown = Fault("UNKNOWN_OUTCOME", "The atomic rename outcome cannot be proved");
                        if (nativeError is int) unknown.Data["win32_error"] = nativeError;
                        throw unknown;
                    }
                    // The replaced old object may now have no namespace link.
                    // Do not reopen the destination or apply named-file link
                    // checks to that old object: prove its held-handle identity
                    // and immutable old bytes before any handle is released.
                    if (previous != null)
                    {
                        if (!String.Equals(Identity(previous.Handle), previousIdentity, StringComparison.Ordinal) ||
                            !String.Equals(Identity(current.Handle), previousIdentity, StringComparison.Ordinal) ||
                            !String.Equals(HashHandle(previous.Handle, MaximumHashBytes), previousHash, StringComparison.Ordinal) ||
                            !String.Equals(HashHandle(current.Handle, MaximumHashBytes), previousHash, StringComparison.Ordinal))
                            throw Fault("UNKNOWN_OUTCOME", "The held old-target object could not be proven after replacement");
                    }
                    temporary.AbsolutePath = parent.AbsolutePath;
                    ValidateParents(parent);
                    ValidatePin(temporary);
                    // Our temporary handle remains open and denies other writers
                    // and deletions. The proof handle allows sharing with our own
                    // existing READ/WRITE/DELETE handle, not new writers.
                    using (Pin final = OpenPin(parent.AbsolutePath, false, PathNative.ReadData,
                        PathNative.ShareRead | PathNative.ShareWrite | PathNative.ShareDelete, false))
                    {
                        string finalHash = HashHandle(final.Handle, MaximumWriteBytes);
                        if (!String.Equals(final.Identity, temporaryIdentity, StringComparison.Ordinal) ||
                            (previousIdentity != null && String.Equals(final.Identity, previousIdentity, StringComparison.Ordinal)) ||
                            !String.Equals(finalHash, contentHash, StringComparison.Ordinal))
                            throw Fault("UNKNOWN_OUTCOME", "The final file identity or hash does not match the committed temporary file");
                        ValidateParents(parent);
                        ValidatePin(final);
                        Dictionary<string, object> committed = WriteMetadata(parent, started, contentHash, bytes.Length);
                        committed.Add("status", "succeeded");
                        committed.Add("finished_at", Timestamp());
                        committed.Add("execution_started", true);
                        committed.Add("previous_sha256", previousHash);
                        committed.Add("file_id", final.Identity.Substring(17));
                        committed.Add("flushed", true);
                        committed.Add("temp_same_parent", true);
                        committed.Add("evidence_digest", Wire.Hash(StrictJson.Bytes(new Dictionary<string, object> {
                            { "old_file_identity", previousIdentity }, { "old_sha256", previousHash },
                            { "temp_file_identity", temporaryIdentity }, { "final_file_identity", final.Identity },
                            { "final_sha256", finalHash }, { "old_handle_verified", previousIdentity != null }
                        })));
                        if (current != null) { current.Dispose(); current = null; }
                        if (previous != null) { previous.Dispose(); previous = null; }
                        transition("COMMITTED", committed);
                        Dictionary<string, object> result = new Dictionary<string, object>(committed, StringComparer.Ordinal);
                        result.Add("created_new", previousIdentity == null);
                        result.Add("final_sha256", finalHash);
                        result.Add("file_identity", final.Identity);
                        result.Add("previous_file_identity", previousIdentity);
                        result.Add("old_handle_verified", previousIdentity != null);
                        return result;
                    }
                }
                catch (WindowsHostFault fault)
                {
                    if (committing && fault.Code != "FAILED_BEFORE_EFFECT" && fault.Code != "UNKNOWN_OUTCOME")
                        throw Fault("UNKNOWN_OUTCOME", "An error occurred after the durable commit boundary");
                    throw;
                }
                catch
                {
                    if (committing) throw Fault("UNKNOWN_OUTCOME", "An error occurred after the durable commit boundary");
                    throw Fault("WRITE_FAILED", "The write failed before the durable commit boundary");
                }
                finally
                {
                    if (current != null) current.Dispose();
                    if (previous != null) previous.Dispose();
                    if (temporary != null)
                    {
                        // Uncertain outcomes retain their temporary evidence.
                        // Known pre-effect failures remove only the pinned owned
                        // temporary object, never a path supplied by a model.
                        if (!renamed && !committing)
                        {
                            try { ValidatePin(temporary); PathNative.TryDeleteOwnedHandle(temporary.Handle); }
                            catch { /* Preserve the object if cleanup identity is uncertain. */ }
                        }
                        temporary.Dispose();
                    }
                }
            }
        }

        private static bool KnownBeforeEffect(ParentLease parent, string previousIdentity,
            string previousHash, Pin temporary, string temporaryIdentity, string contentHash)
        {
            try
            {
                ValidateParents(parent);
                ValidatePin(temporary);
                if (!String.Equals(temporary.Identity, temporaryIdentity, StringComparison.Ordinal) ||
                    !String.Equals(HashHandle(temporary.Handle, MaximumWriteBytes), contentHash, StringComparison.Ordinal)) return false;
                using (Pin unchanged = OpenPin(parent.AbsolutePath, false, PathNative.ReadData,
                    PathNative.ShareRead | PathNative.ShareDelete, true))
                {
                    if (previousIdentity == null) return unchanged == null;
                    return unchanged != null && String.Equals(unchanged.Identity, previousIdentity, StringComparison.Ordinal) &&
                        String.Equals(HashHandle(unchanged.Handle, MaximumHashBytes), previousHash, StringComparison.Ordinal);
                }
            }
            catch { return false; }
        }

        private static Pin CreateTemporary(ParentLease parent)
        {
            // One CSPRNG candidate and CREATE_NEW; collisions fail closed rather
            // than entering an unbounded retry loop.
            byte[] random = new byte[24];
            using (RandomNumberGenerator generator = RandomNumberGenerator.Create()) generator.GetBytes(random);
            string path = Join(parent.Parent.AbsolutePath, ".aao-" + Hex(random) + ".tmp");
            SafeFileHandle handle = PathNative.CreateFileW("\\\\?\\" + path,
                PathNative.ReadData | PathNative.WriteData | PathNative.DeleteAccess,
                PathNative.ShareRead, IntPtr.Zero, PathNative.CreateNew,
                PathNative.OpenReparsePoint | PathNative.WriteThrough, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw Fault("PATH_IO", "Creating a same-directory temporary file rejected (Win32 " + error.ToString() + ")");
            }
            try
            {
                PathNative.HandleInformation info = Information(handle);
                if (info.Links != 1)
                    throw Fault("PATH_ALIAS_REJECTED", "A regular file with multiple hard links is prohibited");
                if ((info.Attributes & (PathNative.ReparseAttribute | PathNative.DirectoryAttribute)) != 0 ||
                    !String.Equals(FinalPath(handle), path, StringComparison.OrdinalIgnoreCase))
                    throw Fault("PATH_IDENTITY_CHANGED", "The temporary path is not the created regular file");
                string id = Identity(handle);
                if (!String.Equals(id.Substring(0, 16), parent.Parent.Identity.Substring(0, 16), StringComparison.Ordinal))
                    throw Fault("PATH_IDENTITY_CHANGED", "The temporary file volume differs from its pinned directory");
                ValidateParents(parent);
                return new Pin { Handle = handle, AbsolutePath = path, Identity = id, Directory = false };
            }
            catch { handle.Dispose(); throw; }
        }

        private static void WriteBytes(SafeFileHandle handle, byte[] bytes, Action check)
        {
            int offset = 0;
            while (offset < bytes.Length)
            {
                RunCheck(check);
                int count = Math.Min(65536, bytes.Length - offset);
                byte[] part = new byte[count];
                Buffer.BlockCopy(bytes, offset, part, 0, count);
                uint written;
                if (!PathNative.WriteFile(handle, part, (uint)count, out written, IntPtr.Zero))
                    throw PathNative.NativeFault("Writing the temporary file");
                if (written == 0 || written > count) throw Fault("WRITE_FAILED", "The temporary write did not progress");
                offset += (int)written;
            }
            RunCheck(check);
        }

        private static Dictionary<string, object> WriteMetadata(ParentLease parent, string started,
            string contentHash, int bytes)
        {
            return new Dictionary<string, object> {
                { "root_id", parent.Root.Grant.RootId }, { "relative_path", parent.RelativePath },
                { "started_at", started }, { "sha256", contentHash }, { "byte_count", bytes },
                { "volume_serial", parent.Parent.Identity.Substring(0, 16) },
                { "parent_file_id", parent.Parent.Identity.Substring(17) }
            };
        }

        private static string Timestamp()
        {
            return DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static bool ValidHash(string value)
        {
            if (value.Length != 64) return false;
            foreach (char c in value) if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
            return true;
        }

        private static bool ValidRootId(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 64) return false;
            foreach (char c in value)
                if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                    !(c >= '0' && c <= '9') && c != '_' && c != '-') return false;
            return true;
        }

        internal static string[] RelativeSegments(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 2048 || value[0] == '\\' || value[0] == '/' || value.IndexOf('/') >= 0)
                throw Fault("PATH_REJECTED", "A bounded relative Windows path is required");
            string[] parts = value.Split('\\');
            foreach (string part in parts) ValidateSegment(part);
            return parts;
        }

        private static void ValidateSegment(string part)
        {
            if (String.IsNullOrEmpty(part) || part.Length > 255 || part == "." || part == ".." ||
                part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal))
                throw Fault("PATH_REJECTED", "Empty, relative, or normalized path aliases are prohibited");
            foreach (char c in part)
                if (c < 32 || c == 127 || c == ':' || c == '\\' || c == '/' || c == '*' || c == '?' ||
                    c == '"' || c == '<' || c == '>' || c == '|')
                    throw Fault("PATH_REJECTED", "Device, stream, and wildcard syntax is prohibited");
            string device = part.Split('.')[0].Trim().ToUpperInvariant();
            if (device == "CON" || device == "PRN" || device == "AUX" || device == "NUL" ||
                device == "CONIN$" || device == "CONOUT$" || device == "CLOCK$" ||
                (device.Length == 4 && (device.StartsWith("COM", StringComparison.Ordinal) || device.StartsWith("LPT", StringComparison.Ordinal)) &&
                    ((device[3] >= '0' && device[3] <= '9') || device[3] == '\u00b9' || device[3] == '\u00b2' || device[3] == '\u00b3')))
                throw Fault("PATH_REJECTED", "Reserved Windows device aliases are prohibited");
        }

        private static PinnedRoot PinRoot(RootGrant grant)
        {
            string value = grant.RootPath;
            if (String.IsNullOrEmpty(value) || value.Length > 2048 || value.Length < 3 ||
                !((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) ||
                value[1] != ':' || value[2] != '\\' || value.IndexOf('/') >= 0)
                throw Fault("ROOT_POLICY", "A local DOS drive root is required");
            string drive = Char.ToUpperInvariant(value[0]).ToString() + ":\\";
            DriveInfo info = new DriveInfo(drive);
            if (info.DriveType != DriveType.Fixed)
                throw Fault("ROOT_POLICY", "Only a fixed local drive may be granted");
            string tail = value.Substring(3);
            if (tail.EndsWith("\\", StringComparison.Ordinal)) tail = tail.Substring(0, tail.Length - 1);
            string[] parts = tail.Length == 0 ? new string[0] : tail.Split('\\');
            foreach (string part in parts) ValidateSegment(part);
            PinnedRoot root = new PinnedRoot();
            root.Grant = new RootGrant(grant.RootId, drive + tail, grant.ReadAllowed, grant.WriteAllowed);
            root.Path = drive + tail;
            try
            {
                root.Ancestors.Add(OpenPin(drive, true, PathNative.DirectoryPinAccess, PathNative.ShareRead | PathNative.ShareWrite, false));
                string current = drive;
                foreach (string part in parts)
                {
                    current = Join(current, part);
                    root.Ancestors.Add(OpenPin(current, true, PathNative.DirectoryPinAccess, PathNative.ShareRead | PathNative.ShareWrite, false));
                }
                foreach (Pin pin in root.Ancestors) ValidatePin(pin);
                return root;
            }
            catch { root.Dispose(); throw; }
        }

        private ParentLease AcquireParent(string rootId, string relativePath, bool write, bool allowEmpty = false)
        {
            if (disposed) throw Fault("PATH_CLOSED", "The path policy has been closed");
            PinnedRoot root;
            if (rootId == null || !roots.TryGetValue(rootId, out root))
                throw Fault("ROOT_DENIED", "The requested root is not granted");
            if (write ? !root.Grant.WriteAllowed : !root.Grant.ReadAllowed)
                throw Fault("ROOT_DENIED", "The requested effect is not granted for this root");
            string[] parts = allowEmpty && relativePath == "" ? new string[0] : RelativeSegments(relativePath);
            ParentLease lease = new ParentLease();
            lease.Root = root;
            lease.RelativePath = String.Join("\\", parts);
            lease.Leaf = parts.Length == 0 ? "" : parts[parts.Length - 1];
            string current = root.Path;
            try
            {
                foreach (Pin pin in root.Ancestors) ValidatePin(pin);
                for (int i = 0; i < parts.Length - 1; i++)
                {
                    current = Join(current, parts[i]);
                    lease.Children.Add(OpenPin(current, true, PathNative.DirectoryPinAccess,
                        PathNative.ShareRead | PathNative.ShareWrite, false));
                }
                lease.AbsolutePath = parts.Length == 0 ? root.Path : Join(current, lease.Leaf);
                ValidateParents(lease);
                return lease;
            }
            catch { lease.Dispose(); throw; }
        }

        private static string Join(string parent, string leaf)
        {
            return parent.EndsWith("\\", StringComparison.Ordinal) ? parent + leaf : parent + "\\" + leaf;
        }

        private static Pin OpenPin(string path, bool? directory, uint access, uint share, bool optional)
        {
            SafeFileHandle handle = PathNative.CreateFileW("\\\\?\\" + path, access, share,
                IntPtr.Zero, PathNative.OpenExisting, PathNative.BackupSemantics | PathNative.OpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                if (optional && (error == 2 || error == 3)) return null;
                WindowsHostFault fault = Fault("PATH_IO", "Opening a validated path rejected");
                fault.Data["win32_error"] = error;
                fault.Data["stage"] = directory == true ? "directory_pin_open" : "file_open";
                throw fault;
            }
            try
            {
                PathNative.HandleInformation info = Information(handle);
                if ((info.Attributes & PathNative.ReparseAttribute) != 0)
                    throw Fault("REPARSE_DENIED", "Reparse points are prohibited");
                bool isDirectory = (info.Attributes & PathNative.DirectoryAttribute) != 0;
                if (!isDirectory && info.Links != 1)
                    throw Fault("PATH_ALIAS_REJECTED", "A regular file with multiple hard links is prohibited");
                if (directory.HasValue && directory.Value != isDirectory)
                    throw Fault("PATH_TYPE", "The path does not have the required file type");
                string finalPath = FinalPath(handle);
                if (!String.Equals(finalPath, path, StringComparison.OrdinalIgnoreCase))
                    throw Fault("PATH_ALIAS", "The opened path resolves to a different canonical name");
                return new Pin { Handle = handle, AbsolutePath = path, Identity = Identity(handle), Directory = isDirectory };
            }
            catch { handle.Dispose(); throw; }
        }

        private static PathNative.HandleInformation Information(SafeFileHandle handle)
        {
            PathNative.HandleInformation info;
            if (!PathNative.GetFileInformationByHandle(handle, out info)) throw PathNative.NativeFault("Reading file metadata");
            return info;
        }

        private static string Identity(SafeFileHandle handle)
        {
            PathNative.FileIdentity info;
            if (!PathNative.GetFileInformationByHandleEx(handle, PathNative.FileIdInfo, out info,
                (uint)Marshal.SizeOf(typeof(PathNative.FileIdentity))))
                throw PathNative.NativeFault("Reading file identity");
            return info.VolumeSerial.ToString("x16") + ":" + Hex(info.FileId);
        }

        private static string FinalPath(SafeFileHandle handle)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint length = PathNative.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            if (length == 0 || length >= buffer.Capacity) throw PathNative.NativeFault("Reading canonical path");
            string value = buffer.ToString();
            if (!value.StartsWith("\\\\?\\", StringComparison.Ordinal) || value.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase))
                throw Fault("PATH_ALIAS", "The opened object is not a local DOS path");
            return value.Substring(4);
        }

        private static void ValidatePin(Pin pin)
        {
            PathNative.HandleInformation info = Information(pin.Handle);
            if (!pin.Directory && info.Links != 1)
                throw Fault("PATH_ALIAS_REJECTED", "A regular file with multiple hard links is prohibited");
            if ((info.Attributes & PathNative.ReparseAttribute) != 0 ||
                ((info.Attributes & PathNative.DirectoryAttribute) != 0) != pin.Directory ||
                !String.Equals(pin.Identity, Identity(pin.Handle), StringComparison.Ordinal) ||
                !String.Equals(pin.AbsolutePath, FinalPath(pin.Handle), StringComparison.OrdinalIgnoreCase))
                throw Fault("PATH_IDENTITY_CHANGED", "The pinned path identity changed");
        }

        private static void ValidateParents(ParentLease parent)
        {
            foreach (Pin pin in parent.Root.Ancestors) ValidatePin(pin);
            foreach (Pin pin in parent.Children) ValidatePin(pin);
        }

        private static long Size(PathNative.HandleInformation information)
        {
            ulong size = ((ulong)information.SizeHigh << 32) | information.SizeLow;
            if (size > Int64.MaxValue) throw Fault("OUTPUT_LIMIT", "File size exceeds the host range");
            return (long)size;
        }

        private static long FileSize(SafeFileHandle handle) { return Size(Information(handle)); }

        private static void SeekStart(SafeFileHandle handle)
        {
            long position;
            if (!PathNative.SetFilePointerEx(handle, 0, out position, 0) || position != 0)
                throw PathNative.NativeFault("Seeking the opened file");
        }

        private static byte[] ReadExact(SafeFileHandle handle, int size, Action check = null)
        {
            return ReadAt(handle, 0, size, check);
        }

        private static byte[] ReadAt(SafeFileHandle handle, long offsetBytes, int size, Action check)
        {
            RunCheck(check);
            long position;
            if (!PathNative.SetFilePointerEx(handle, offsetBytes, out position, 0) || position != offsetBytes)
                throw PathNative.NativeFault("Seeking the opened file");
            byte[] result = new byte[size];
            int offset = 0;
            while (offset < size)
            {
                RunCheck(check);
                int count = Math.Min(4096, size - offset);
                byte[] buffer = new byte[count];
                uint read;
                if (!PathNative.ReadFile(handle, buffer, (uint)count, out read, IntPtr.Zero))
                    throw PathNative.NativeFault("Reading the opened file");
                if (read == 0 || read > count) throw Fault("PATH_CHANGED", "The opened file length changed");
                Buffer.BlockCopy(buffer, 0, result, offset, (int)read);
                offset += (int)read;
            }
            RunCheck(check);
            return result;
        }

        private static string HashHandle(SafeFileHandle handle, long maxBytes, Action check = null)
        {
            RunCheck(check);
            long size = FileSize(handle);
            if (size > maxBytes) throw Fault("OUTPUT_LIMIT", "File exceeds the requested hash limit");
            SeekStart(handle);
            using (SHA256 hash = SHA256.Create())
            {
                byte[] buffer = new byte[65536];
                long total = 0;
                while (total < size)
                {
                    RunCheck(check);
                    uint count = (uint)Math.Min(buffer.Length, size - total);
                    uint read;
                    if (!PathNative.ReadFile(handle, buffer, count, out read, IntPtr.Zero))
                        throw PathNative.NativeFault("Hashing the opened file");
                    if (read == 0 || read > count) throw Fault("PATH_CHANGED", "The opened file length changed");
                    hash.TransformBlock(buffer, 0, (int)read, null, 0);
                    total += read;
                }
                hash.TransformFinalBlock(new byte[0], 0, 0);
                if (FileSize(handle) != size) throw Fault("PATH_CHANGED", "The opened file length changed");
                RunCheck(check);
                return Hex(hash.Hash);
            }
        }

        private static void RunCheck(Action check) { if (check != null) check(); }

        private static string Hex(byte[] value)
        {
            StringBuilder result = new StringBuilder(value.Length * 2);
            foreach (byte item in value) result.Append(item.ToString("x2"));
            return result.ToString();
        }

        private static WindowsHostFault Fault(string code, string message)
        {
            WindowsHostFault fault = new WindowsHostFault(code);
            fault.Data["redacted_diagnostic"] = message;
            return fault;
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            foreach (PinnedRoot root in roots.Values) root.Dispose();
            roots.Clear();
        }
    }
}
