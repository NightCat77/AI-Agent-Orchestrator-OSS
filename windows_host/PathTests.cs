using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Aao.WindowsHost
{
    public static partial class HostTests
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint control,
            byte[] input, uint inputSize, IntPtr output, uint outputSize,
            out uint returned, IntPtr overlapped);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateHardLinkW(string newFile, string existingFile, IntPtr security);

        private static void PathAssert(bool condition, string name)
        {
            if (!condition) throw new Exception("PATH_TEST_FAILED:" + name);
        }

        private static void PathExpectFault(Action action, string code)
        {
            try { action(); }
            catch (WindowsHostFault fault)
            {
                PathAssert(fault.Code == code, "expected_" + code + "_received_" + fault.Code);
                return;
            }
            throw new Exception("PATH_TEST_FAILED:missing_" + code);
        }

        private static void PathNoSecrets(Dictionary<string, object> record)
        {
            foreach (KeyValuePair<string, object> field in record)
            {
                PathAssert(!(field.Value is byte[]), "journal_has_no_content_bytes");
                PathAssert(field.Key != "content" && field.Key != "absolute_path" && field.Key != "root_path", "journal_has_no_raw_content_or_absolute_path");
            }
        }

        // Create a real directory junction without a shell or privileged symbolic
        // link operation. The caller supplies an owned disposable Windows root.
        private static void PathCreateJunction(string path, string target)
        {
            Directory.CreateDirectory(path);
            string substitute = "\\??\\" + target;
            byte[] substituteBytes = Encoding.Unicode.GetBytes(substitute);
            byte[] printBytes = Encoding.Unicode.GetBytes(target);
            byte[] names = Encoding.Unicode.GetBytes(substitute + "\0" + target + "\0");
            byte[] payload = new byte[16 + names.Length];
            Buffer.BlockCopy(BitConverter.GetBytes((uint)0xA0000003), 0, payload, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((ushort)(8 + names.Length)), 0, payload, 4, 2);
            Buffer.BlockCopy(BitConverter.GetBytes((ushort)0), 0, payload, 8, 2);
            Buffer.BlockCopy(BitConverter.GetBytes((ushort)substituteBytes.Length), 0, payload, 10, 2);
            Buffer.BlockCopy(BitConverter.GetBytes((ushort)(substituteBytes.Length + 2)), 0, payload, 12, 2);
            Buffer.BlockCopy(BitConverter.GetBytes((ushort)printBytes.Length), 0, payload, 14, 2);
            Buffer.BlockCopy(names, 0, payload, 16, names.Length);
            using (SafeFileHandle handle = PathNative.CreateFileW("\\\\?\\" + path,
                PathNative.WriteData, PathNative.ShareRead | PathNative.ShareWrite,
                IntPtr.Zero, PathNative.OpenExisting,
                PathNative.OpenReparsePoint | PathNative.BackupSemantics, IntPtr.Zero))
            {
                PathAssert(!handle.IsInvalid, "junction_fixture_open");
                uint returned;
                PathAssert(DeviceIoControl(handle, 0x000900A4, payload, (uint)payload.Length,
                    IntPtr.Zero, 0, out returned, IntPtr.Zero), "junction_fixture_created");
            }
            PathAssert((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0, "junction_fixture_is_real_reparse_point");
        }

        private static void PathDeleteOwnedTree(string disposableRoot, string target)
        {
            string parent = Path.GetFullPath(disposableRoot).TrimEnd('\\') + "\\";
            string absolute = Path.GetFullPath(target);
            PathAssert(absolute.StartsWith(parent, StringComparison.OrdinalIgnoreCase) &&
                Path.GetFileName(absolute).StartsWith("path-tests-", StringComparison.Ordinal), "cleanup_is_inside_disposable_root");
            PathAssert((File.GetAttributes(absolute) & FileAttributes.ReparsePoint) == 0, "cleanup_root_is_not_reparse");
            Directory.Delete(absolute, true);
        }

        public static int RunPaths(string ignoredRuntimeRoot)
        {
            // Ordinary path grants never inherit the trusted runtime bootstrap
            // exception. Use one fixed normal user-profile fixture base, without
            // an environment override or a caller-controlled path mode.
            string disposableRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                "AI-Agent-Orchestrator-Phase4-Tests");
            Directory.CreateDirectory(disposableRoot);
            PathAssert((File.GetAttributes(disposableRoot) & FileAttributes.ReparsePoint) == 0, "ordinary_fixture_base_is_not_reparse");
            string root = Path.Combine(disposableRoot, "path-tests-" + Guid.NewGuid().ToString("N"));
            string outside = Path.Combine(disposableRoot, "path-tests-outside-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(outside);
            Directory.CreateDirectory(Path.Combine(root, "Sub"));
            Directory.CreateDirectory(Path.Combine(outside, "Child"));
            byte[] original = Encoding.UTF8.GetBytes("bounded Windows fixture\n");
            byte[] replacement = Encoding.UTF8.GetBytes("atomic replacement\n");
            string source = Path.Combine(root, "Sub", "Value.txt");
            File.WriteAllBytes(source, original);
            File.WriteAllBytes(Path.Combine(outside, "escape.txt"), original);
            int count = 0;
            bool success = false;
            string junction = Path.Combine(root, "Junction");
            try
            {
                if (UserSecurity.Runtime.BootstrapVirtualized)
                {
                    PathExpectFault(delegate {
                        using (PathBoundary denied = new PathBoundary(new[] {
                            new RootGrant("ordinary-runtime", UserSecurity.LogicalRoot, true, false)
                        })) { }
                    }, "PATH_ALIAS"); count++;
                }
                using (PathBoundary boundary = new PathBoundary(new[] {
                    new RootGrant("rw", root, true, true),
                    new RootGrant("read", root, true, false),
                    new RootGrant("write", root, false, true)
                }))
                {
                    PathAssert(Encoding.UTF8.GetString(boundary.ReadFile("rw", "sub\\value.txt", 1024)) == Encoding.UTF8.GetString(original), "read_is_case_insensitive"); count++;
                    PathAssert(boundary.HashFile("rw", "Sub\\Value.txt", 1024) == Wire.Hash(original), "hash_uses_opened_file"); count++;
                    Dictionary<string, object> stat = boundary.Stat("rw", "Sub\\Value.txt");
                    PathAssert((string)stat["type"] == "file" && (long)stat["size_bytes"] == original.Length && ((string)stat["file_identity"]).Length == 49, "stat_has_handle_identity"); count++;
                    PathAssert((string)boundary.Stat("rw", "Sub")["type"] == "directory", "stat_directory"); count++;
                    PathExpectFault(delegate { boundary.ReadFile("missing", "Sub\\Value.txt", 1024); }, "ROOT_DENIED"); count++;
                    PathExpectFault(delegate { boundary.ReadFile("write", "Sub\\Value.txt", 1024); }, "ROOT_DENIED"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("read", "new.txt", replacement, null, delegate { }); }, "ROOT_DENIED"); count++;

                    string[] invalid = new[] {
                        "..\\escape.txt", ".\\Sub\\Value.txt", "Sub\\..\\Value.txt", "Sub\\.\\Value.txt",
                        "\\\\server\\share\\escape.txt", "\\\\?\\C:\\escape.txt", "\\\\.\\NUL", "C:\\Windows\\win.ini",
                        "Sub\\Value.txt:secret", "Sub\\Value.txt.", "Sub\\Value.txt ", "Sub\\\\Value.txt",
                        "Sub/Value.txt", "NUL", "CON.txt", "COM1.txt", "LPT9", "COM\u00b9.txt", "CONIN$",
                        "", "\\escape.txt", "Sub\\a\0b", "Sub\\*.txt"
                    };
                    foreach (string value in invalid)
                    {
                        string captured = value;
                        PathExpectFault(delegate { boundary.ReadFile("rw", captured, 1024); }, "PATH_REJECTED"); count++;
                    }
                    PathExpectFault(delegate { boundary.ReadFile("rw", null, 1024); }, "PATH_REJECTED"); count++;
                    PathExpectFault(delegate { boundary.ReadFile("rw", "Sub\\Value.txt", 1); }, "OUTPUT_LIMIT"); count++;
                    PathExpectFault(delegate { boundary.ReadFile("rw", "Sub\\Value.txt", PathBoundary.MaximumReadBytes + 1); }, "OUTPUT_LIMIT"); count++;
                    PathExpectFault(delegate { boundary.HashFile("rw", "Sub\\Value.txt", 1); }, "OUTPUT_LIMIT"); count++;
                    PathExpectFault(delegate { boundary.HashFile("rw", "Sub\\Value.txt", PathBoundary.MaximumHashBytes + 1); }, "OUTPUT_LIMIT"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "oversized.txt", new byte[PathBoundary.MaximumWriteBytes + 1], null, delegate { }); }, "INPUT_LIMIT"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "no-journal.txt", replacement, null, null); }, "JOURNAL_REQUIRED"); count++;

                    int transitions = 0;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "Sub\\Value.txt", replacement, null, delegate { transitions++; }); }, "STALE_HASH");
                    PathAssert(transitions == 0 && Wire.Hash(File.ReadAllBytes(source)) == Wire.Hash(original), "existing_null_hash_has_no_effect"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "Sub\\Value.txt", replacement, new string('0', 64), delegate { transitions++; }); }, "STALE_HASH");
                    PathAssert(transitions == 0 && Wire.Hash(File.ReadAllBytes(source)) == Wire.Hash(original), "stale_hash_has_no_effect"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "absent.txt", replacement, Wire.Hash(original), delegate { transitions++; }); }, "STALE_HASH");
                    PathAssert(transitions == 0 && !File.Exists(Path.Combine(root, "absent.txt")), "absent_expected_hash_has_no_effect"); count++;

                    List<string> phases = new List<string>();
                    Action<string, Dictionary<string, object>> journal = delegate(string phase, Dictionary<string, object> record) {
                        PathNoSecrets(record);
                        phases.Add(phase);
                        if (phase == "COMMITTED")
                            PathAssert((string)record["status"] == "succeeded" && (bool)record["execution_started"] && record.ContainsKey("started_at") && record.ContainsKey("finished_at"), "committed_has_terminal_evidence");
                    };
                    Dictionary<string, object> created = boundary.WriteFileAtomic("write", "Created.txt", replacement, null, journal);
                    PathAssert((bool)created["created_new"] && (string)created["final_sha256"] == Wire.Hash(replacement) && Wire.Hash(File.ReadAllBytes(Path.Combine(root, "Created.txt"))) == Wire.Hash(replacement), "create_new_is_atomic_and_hash_proven"); count++;
                    PathAssert(String.Join(",", phases.ToArray()) == "EXECUTING,COMMITTING,COMMITTED", "write_durable_phase_order"); count++;
                    phases.Clear();
                    using (FileStream old = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                    {
                        PathNative.FileIdentity before;
                        PathAssert(PathNative.GetFileInformationByHandleEx(old.SafeFileHandle, PathNative.FileIdInfo, out before,
                            (uint)Marshal.SizeOf(typeof(PathNative.FileIdentity))), "old_handle_initial_identity");
                        string oldId = before.VolumeSerial.ToString("x16") + ":" + String.Concat(before.FileId.Select(b => b.ToString("x2")));
                        Dictionary<string, object> replaced = boundary.WriteFileAtomic("rw", "Sub\\Value.txt", replacement, Wire.Hash(original), journal);
                        PathAssert(!(bool)replaced["created_new"] && (string)replaced["previous_sha256"] == Wire.Hash(original) && (string)replaced["final_sha256"] == Wire.Hash(replacement), "replace_proves_previous_and_final_hash"); count++;
                        byte[] oldBytes = new byte[original.Length];
                        PathAssert(old.Read(oldBytes, 0, oldBytes.Length) == original.Length && Wire.Hash(oldBytes) == Wire.Hash(original), "open_old_handle_retains_original_content"); count++;
                        PathNative.FileIdentity after;
                        PathAssert(PathNative.GetFileInformationByHandleEx(old.SafeFileHandle, PathNative.FileIdInfo, out after,
                            (uint)Marshal.SizeOf(typeof(PathNative.FileIdentity))) && before.VolumeSerial == after.VolumeSerial && before.FileId.SequenceEqual(after.FileId), "open_old_handle_retains_old_identity"); count++;
                        PathAssert((bool)replaced["old_handle_verified"] && (string)replaced["previous_file_identity"] == oldId && (string)replaced["file_identity"] != oldId, "new_name_is_distinct_temp_identity"); count++;
                        PathAssert(String.Join(",", phases.ToArray()) == "EXECUTING,COMMITTING,COMMITTED", "existing_replace_durable_phase_order"); count++;
                    }
                    PathAssert(Wire.Hash(File.ReadAllBytes(source)) == Wire.Hash(replacement), "replace_changes_real_file"); count++;
                    Dictionary<string, object> emptied = boundary.WriteFileAtomic("rw", "empty.txt", new byte[0], null, journal);
                    PathAssert((string)emptied["final_sha256"] == Wire.Hash(new byte[0]) && boundary.ReadFile("rw", "empty.txt", 0).Length == 0, "empty_file_write_and_read"); count++;

                    // Replace the target with a different file of identical
                    // bytes during EXECUTING: hash alone cannot establish identity.
                    string stale = Path.Combine(root, "stale.txt");
                    File.WriteAllBytes(stale, original);
                    PathExpectFault(delegate {
                        boundary.WriteFileAtomic("rw", "stale.txt", replacement, Wire.Hash(original),
                            delegate(string phase, Dictionary<string, object> record) {
                                if (phase == "EXECUTING") {
                                    File.Move(stale, Path.Combine(root, "stale-original.txt"));
                                    File.WriteAllBytes(stale, original);
                                }
                            });
                    }, "PATH_IDENTITY_CHANGED");
                    PathAssert(Wire.Hash(File.ReadAllBytes(stale)) == Wire.Hash(original), "stale_identity_not_written_even_with_matching_hash"); count++;

                    // Ancestors cannot be renamed while the boundary owns them.
                    bool parentRenameDenied = false;
                    string subIdentity = (string)boundary.Stat("rw", "Sub")["file_identity"];
                    string subSourceHash = boundary.HashFile("rw", "Sub\\Value.txt", 1024);
                    boundary.WriteFileAtomic("rw", "Sub\\Pinned.txt", replacement, null,
                        delegate(string phase, Dictionary<string, object> record) {
                            if (phase == "EXECUTING") {
                                try { Directory.Move(Path.Combine(root, "Sub"), Path.Combine(root, "Moved")); }
                                catch (IOException) { parentRenameDenied = true; }
                            }
                        });
                    PathAssert(parentRenameDenied && Directory.Exists(Path.Combine(root, "Sub")) && !Directory.Exists(Path.Combine(root, "Moved")), "ancestor_handle_omits_delete_sharing"); count++;
                    PathAssert((string)boundary.Stat("rw", "Sub")["file_identity"] == subIdentity && boundary.HashFile("rw", "Sub\\Value.txt", 1024) == subSourceHash, "denied_parent_rename_preserves_identity_and_source"); count++;

                    // A real sharing conflict causes a rename failure. The old
                    // target AND named temporary object must both be proven
                    // unchanged before claiming FAILED_BEFORE_EFFECT.
                    string blocked = Path.Combine(root, "blocked-replace.txt");
                    File.WriteAllBytes(blocked, original);
                    FileStream blocker = null;
                    try
                    {
                        PathExpectFault(delegate {
                            boundary.WriteFileAtomic("rw", "blocked-replace.txt", replacement, Wire.Hash(original),
                                delegate(string phase, Dictionary<string, object> record) {
                                    if (phase == "COMMITTING") blocker = new FileStream(blocked, FileMode.Open, FileAccess.Read, FileShare.Read);
                                });
                        }, "FAILED_BEFORE_EFFECT");
                    }
                    finally { if (blocker != null) blocker.Dispose(); }
                    PathAssert(Wire.Hash(File.ReadAllBytes(blocked)) == Wire.Hash(original), "failed_rename_old_target_proven_unchanged"); count++;

                    PathExpectFault(delegate {
                        boundary.WriteFileAtomic("rw", "uncertain-before.txt", replacement, null,
                            delegate(string phase, Dictionary<string, object> record) {
                                if (phase == "COMMITTING") throw new IOException("test durable flush uncertainty");
                            });
                    }, "UNKNOWN_OUTCOME");
                    PathAssert(!File.Exists(Path.Combine(root, "uncertain-before.txt")) && Directory.GetFiles(root, ".aao-*.tmp").Length > 0, "uncertain_commit_retains_temporary_evidence"); count++;

                    PathExpectFault(delegate {
                        boundary.WriteFileAtomic("rw", "uncertain-after.txt", replacement, null,
                            delegate(string phase, Dictionary<string, object> record) {
                                if (phase == "COMMITTED") throw new IOException("test committed journal loss");
                            });
                    }, "UNKNOWN_OUTCOME");
                    PathAssert(Wire.Hash(File.ReadAllBytes(Path.Combine(root, "uncertain-after.txt"))) == Wire.Hash(replacement), "post_effect_journal_failure_never_reports_succeeded"); count++;

                    // A name below a granted root is insufficient authority for
                    // an object with another hard link. Prove the current link
                    // count; this does not assert anything about historic origin.
                    string hardSource = Path.Combine(root, "hard-source.txt");
                    string hardSecond = Path.Combine(outside, "hard-second.txt");
                    File.WriteAllBytes(hardSource, original);
                    PathAssert(boundary.HashFile("rw", "hard-source.txt", 1024) == Wire.Hash(original), "single_link_before_alias_pass"); count++;
                    PathAssert(CreateHardLinkW(hardSecond, hardSource, IntPtr.Zero), "real_same_volume_hard_link_fixture");
                    using (SafeFileHandle handle = PathNative.CreateFileW("\\\\?\\" + hardSource, PathNative.ReadAttributes,
                        PathNative.ShareRead | PathNative.ShareWrite | PathNative.ShareDelete,
                        IntPtr.Zero, PathNative.OpenExisting, PathNative.OpenReparsePoint, IntPtr.Zero))
                    {
                        PathNative.HandleInformation info;
                        PathAssert(!handle.IsInvalid && PathNative.GetFileInformationByHandle(handle, out info) && info.Links == 2, "hard_link_fixture_has_two_real_links");
                    }
                    PathExpectFault(delegate { boundary.ReadFile("rw", "hard-source.txt", 1024); }, "PATH_ALIAS_REJECTED"); count++;
                    PathExpectFault(delegate { boundary.HashFile("rw", "hard-source.txt", 1024); }, "PATH_ALIAS_REJECTED"); count++;
                    PathExpectFault(delegate { boundary.Stat("rw", "hard-source.txt"); }, "PATH_ALIAS_REJECTED"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "hard-source.txt", replacement, Wire.Hash(original), journal); }, "PATH_ALIAS_REJECTED"); count++;
                    PathAssert(Wire.Hash(File.ReadAllBytes(hardSecond)) == Wire.Hash(original), "hard_link_alias_write_did_not_mutate"); count++;
                    File.Delete(hardSecond);
                    PathAssert(boundary.HashFile("rw", "hard-source.txt", 1024) == Wire.Hash(original) &&
                        (string)boundary.Stat("rw", "hard-source.txt")["type"] == "file", "single_link_after_removing_only_fixture_alias_pass"); count++;

                    PathExpectFault(delegate {
                        boundary.WriteFileAtomic("rw", "hard-source.txt", replacement, Wire.Hash(original),
                            delegate(string phase, Dictionary<string, object> record) {
                                if (phase == "EXECUTING") PathAssert(CreateHardLinkW(hardSecond, hardSource, IntPtr.Zero), "precommit_link_fixture_created");
                            });
                    }, "PATH_ALIAS_REJECTED");
                    PathAssert(Wire.Hash(File.ReadAllBytes(hardSource)) == Wire.Hash(original), "precommit_hard_link_alias_is_rejected"); count++;
                    File.Delete(hardSecond);

                    PathCreateJunction(junction, outside);
                    PathExpectFault(delegate { boundary.ReadFile("rw", "Junction\\escape.txt", 1024); }, "REPARSE_DENIED"); count++;
                    PathExpectFault(delegate { boundary.Stat("rw", "Junction"); }, "REPARSE_DENIED"); count++;
                    PathExpectFault(delegate { boundary.WriteFileAtomic("rw", "Junction\\escape.txt", replacement, Wire.Hash(original), journal); }, "REPARSE_DENIED"); count++;
                    PathAssert(Wire.Hash(File.ReadAllBytes(Path.Combine(outside, "escape.txt"))) == Wire.Hash(original), "junction_denies_read_and_write_escape"); count++;
                    PathExpectFault(delegate {
                        using (PathBoundary denied = new PathBoundary(new[] { new RootGrant("escape", Path.Combine(junction, "Child"), true, false) })) { }
                    }, "REPARSE_DENIED"); count++;
                    PathExpectFault(delegate {
                        using (PathBoundary denied = new PathBoundary(new[] { new RootGrant("unc", "\\\\server\\share", true, false) })) { }
                    }, "ROOT_POLICY"); count++;
                    PathExpectFault(delegate {
                        using (PathBoundary denied = new PathBoundary(new[] { new RootGrant("device", "\\\\?\\" + root, true, false) })) { }
                    }, "ROOT_POLICY"); count++;
                }
                // Remove the junction itself before any recursive fixture cleanup.
                Directory.Delete(junction, false);
                success = true;
                return count;
            }
            finally
            {
                if (success)
                {
                    PathDeleteOwnedTree(disposableRoot, root);
                    PathDeleteOwnedTree(disposableRoot, outside);
                }
                // A failing case retains local fixture evidence for consultation.
            }
        }
    }
}
