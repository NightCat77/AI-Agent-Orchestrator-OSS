using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
namespace Aao.WindowsHost {
 public static class UserSecurity {
  static readonly object RuntimeLock=new object();static TrustedRuntimeRoot runtime;
  internal static TrustedRuntimeRoot Runtime {get{lock(RuntimeLock){if(runtime==null)runtime=TrustedRuntimeRoot.Open();return runtime;}}}
  public static string LogicalRoot {get{return TrustedRuntimeRoot.LogicalRoot;}}
  public static string Root {get{Runtime.Validate();return Runtime.PhysicalRuntimeRoot;}}
  internal static string StatePath(string name){return Runtime.StatePath(name);}
  public static SecurityIdentifier Sid {get{using(var w=WindowsIdentity.GetCurrent())return w.User;}}
  public static string IdentityHash {get{return Wire.Hash(Wire.Bytes(Sid.Value));}}
  public static FileSecurity FileAcl(){var s=new FileSecurity();s.SetAccessRuleProtection(true,false);s.SetOwner(Sid);s.AddAccessRule(new FileSystemAccessRule(Sid,FileSystemRights.FullControl,AccessControlType.Allow));return s;}
  public static DirectorySecurity DirectoryAcl(){var s=new DirectorySecurity();s.SetAccessRuleProtection(true,false);s.SetOwner(Sid);s.AddAccessRule(new FileSystemAccessRule(Sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));return s;}
  public static void RequireNotElevated(){using(var identity=WindowsIdentity.GetCurrent()){IntPtr value=Marshal.AllocHGlobal(4);try{int length;if(!GetTokenInformation(identity.Token,20,value,4,out length))throw new WindowsHostFault("TOKEN_QUERY_FAILED");if(Marshal.ReadInt32(value)!=0)throw new WindowsHostFault("ADMIN_FORBIDDEN");}finally{Marshal.FreeHGlobal(value);}}}
  public static void EnsureRuntime(){RequireNotElevated();string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;CheckLocalPath(exe);Runtime.Validate();using(var binary=Runtime.OpenOwnedFile(exe,Path.GetFileName(exe))){VerifyAcl(Directory.GetAccessControl(Root),true);VerifyPrivateHandle(binary);}Runtime.Validate();}
  public static void CheckLocalPath(string path){if(string.IsNullOrEmpty(path)||path.Length<3||path[1]!=':'||path[2]!='\\'||path.StartsWith("\\"))throw new WindowsHostFault("LOCAL_PATH_REQUIRED");string full=Path.GetFullPath(path);for(string cursor=full;cursor!=null;cursor=Path.GetDirectoryName(cursor)){if(File.Exists(cursor)||Directory.Exists(cursor)){if((File.GetAttributes(cursor)&FileAttributes.ReparsePoint)!=0)throw new WindowsHostFault("RUNTIME_REPARSE");}if(Path.GetPathRoot(cursor)==cursor)break;}}
  static void VerifyAcl(FileSystemSecurity security,bool directory){if(!security.AreAccessRulesProtected||!Sid.Equals(security.GetOwner(typeof(SecurityIdentifier))))throw new WindowsHostFault("ACL_UNSAFE");var rules=security.GetAccessRules(true,true,typeof(SecurityIdentifier));if(rules.Count!=1)throw new WindowsHostFault("ACL_UNSAFE");var rule=(FileSystemAccessRule)rules[0];if(rule.IsInherited||rule.AccessControlType!=AccessControlType.Allow||!Sid.Equals(rule.IdentityReference)||rule.FileSystemRights!=FileSystemRights.FullControl)throw new WindowsHostFault("ACL_UNSAFE");}
  // Generic trusted-private/test paths only: this is an ACL check, never a grant.
  public static void VerifyPrivateFile(string path){CheckLocalPath(path);
   using(var file=PathNative.CreateFileW("\\\\?\\"+path,PathNative.ReadAttributes|0x20000,
      PathNative.ShareRead|PathNative.ShareWrite|PathNative.ShareDelete,IntPtr.Zero,
      PathNative.OpenExisting,PathNative.OpenReparsePoint|PathNative.BackupSemantics,IntPtr.Zero)){
    if(file.IsInvalid)throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");VerifyPrivateHandle(file);
   }}
  static void VerifyRuntimePrivateFile(string path){CheckLocalPath(path);
   using(var file=Runtime.OpenOwnedFile(path,Path.GetFileName(path))){VerifyPrivateHandle(file);}}
  internal static void ValidatePrivateDescriptor(RawSecurityDescriptor s,bool protectedDacl){
   if(s==null||!protectedDacl||(s.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
       s.DiscretionaryAcl==null||s.DiscretionaryAcl.Count!=1||!Sid.Equals(s.Owner))
    throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
   var ace=s.DiscretionaryAcl[0] as CommonAce;
   if(ace==null||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
       ace.AceFlags!=AceFlags.None||!Sid.Equals(ace.SecurityIdentifier)||ace.AccessMask!=0x1f01ff)
    throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
  }
  internal static void ValidatePrivateFileMetadata(uint type,PathNative.HandleInformation attrs,PathNative.FileIdentity id){
   if(type!=1||(attrs.Attributes&(PathNative.DirectoryAttribute|PathNative.ReparseAttribute))!=0||
      attrs.Links!=1||id.VolumeSerial==0||id.FileId==null||id.FileId.Length!=16||id.FileId.All(b=>b==0))
    throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
  }
  internal static System.Collections.Generic.Dictionary<string,object> VerifyPrivateHandle(SafeFileHandle file){
   IntPtr owner,group,dacl,sacl,sd=IntPtr.Zero;
   try{uint code=GetSecurityInfo(file.DangerousGetHandle(),1,5,out owner,out group,out dacl,out sacl,out sd);
    if(code!=0||sd==IntPtr.Zero||owner==IntPtr.Zero||dacl==IntPtr.Zero)
     throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
    ushort control;uint revision;
    if(!GetSecurityDescriptorControl(sd,out control,out revision))throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
    int length=GetSecurityDescriptorLength(sd);if(length<=0||length>65536)throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
    byte[] bytes=new byte[length];Marshal.Copy(sd,bytes,0,length);
    ValidatePrivateDescriptor(new RawSecurityDescriptor(bytes,0),(control&0x1000)!=0);
    PathNative.HandleInformation attrs;PathNative.FileIdentity id;
    if(!PathNative.GetFileInformationByHandle(file,out attrs)||
       !PathNative.GetFileInformationByHandleEx(file,PathNative.FileIdInfo,out id,
          (uint)Marshal.SizeOf(typeof(PathNative.FileIdentity))))throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");
    ValidatePrivateFileMetadata(GetFileType(file),attrs,id);
    return Wire.Obj("volume_serial",id.VolumeSerial.ToString("x16"),"file_id",String.Concat(id.FileId.Select(b=>b.ToString("x2"))));
   }catch{throw new WindowsHostFault("PRIVATE_FILE_SECURITY_INVALID");}
   finally{if(sd!=IntPtr.Zero)LocalFree(sd);}
  }
  public static string InstanceId(){string path=StatePath("host-instance.txt");if(!File.Exists(path)){byte[] bytes=Wire.Bytes(Guid.NewGuid().ToString("D"));using(var file=new FileStream(path,FileMode.CreateNew,FileSystemRights.Read|FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,FileAcl())){file.Write(bytes,0,bytes.Length);file.Flush(true);}}VerifyRuntimePrivateFile(path);if(new FileInfo(path).Length!=36)throw new WindowsHostFault("INSTANCE_INVALID");string value=Wire.Utf8.GetString(File.ReadAllBytes(path));Guid id;if(!Guid.TryParseExact(value,"D",out id)||id.ToString("D")!=value)throw new WindowsHostFault("INSTANCE_INVALID");return value;}
  public static byte[] Secret(bool bootstrap){string path=StatePath("auth.dpapi");if(bootstrap&&!File.Exists(path)){byte[] fresh=Wire.Random(32);byte[] blob=ProtectedData.Protect(fresh,Wire.Bytes("AAO-WH-DPAPI-V1"),DataProtectionScope.CurrentUser);using(var f=new FileStream(path,FileMode.CreateNew,FileSystemRights.Read|FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,FileAcl())){f.Write(blob,0,blob.Length);f.Flush(true);}Array.Clear(fresh,0,fresh.Length);}
   if(!File.Exists(path))throw new WindowsHostFault("SECRET_MISSING");VerifyRuntimePrivateFile(path);if(new FileInfo(path).Length>4096)throw new WindowsHostFault("SECRET_INVALID");try{byte[] master=ProtectedData.Unprotect(File.ReadAllBytes(path),Wire.Bytes("AAO-WH-DPAPI-V1"),DataProtectionScope.CurrentUser);if(master.Length!=32)throw new Exception();return master;}catch{throw new WindowsHostFault("SECRET_INVALID");}}
  public static string PipeDescriptor(SafePipeHandle pipe){IntPtr owner,group,dacl,sacl,sd;uint code=GetSecurityInfo(pipe.DangerousGetHandle(),6,5,out owner,out group,out dacl,out sacl,out sd);if(code!=0)throw new WindowsHostFault("PIPE_ACL_QUERY");try{int length=GetSecurityDescriptorLength(sd);byte[] bytes=new byte[length];Marshal.Copy(sd,bytes,0,length);var s=new RawSecurityDescriptor(bytes,0);if((s.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||s.DiscretionaryAcl==null||s.DiscretionaryAcl.Count!=1||!Sid.Equals(s.Owner))throw new WindowsHostFault("PIPE_ACL_UNSAFE");var ace=s.DiscretionaryAcl[0] as CommonAce;if(ace==null||ace.AceQualifier!=AceQualifier.AccessAllowed||ace.AceFlags!=AceFlags.None||!Sid.Equals(ace.SecurityIdentifier)||ace.AccessMask!=0x1f01ff)throw new WindowsHostFault("PIPE_ACL_UNSAFE");return s.GetSddlForm(AccessControlSections.Owner|AccessControlSections.Access);}finally{LocalFree(sd);}}
  public static NamedPipeServerStream CreatePipe(out string descriptor,out uint flags){IntPtr sd;string sddl="O:"+Sid.Value+"D:P(A;;FA;;;"+Sid.Value+")";uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl,1,out sd,out size))throw new WindowsHostFault("PIPE_ACL_CREATE");SafePipeHandle handle=null;try{var sa=new SecurityAttributes{Length=Marshal.SizeOf(typeof(SecurityAttributes)),Descriptor=sd,Inherit=false};handle=CreateNamedPipe("\\\\.\\pipe\\"+Wire.PipeName,0x40080003,8,1,65536,65536,1000,ref sa);if(handle.IsInvalid)throw new WindowsHostFault("PIPE_CREATE_"+Marshal.GetLastWin32Error());descriptor=PipeDescriptor(handle);uint o,i,n;if(!GetNamedPipeInfo(handle,out flags,out o,out i,out n)||(flags&8)!=8)throw new WindowsHostFault("PIPE_REMOTE_FLAG_"+flags.ToString("x8"));return new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);}catch{if(handle!=null)handle.Dispose();throw;}finally{LocalFree(sd);}}
  public static void VerifyPeer(SafePipeHandle pipe,bool server){uint pid;bool ok=server?GetNamedPipeClientProcessId(pipe,out pid):GetNamedPipeServerProcessId(pipe,out pid);if(!ok)throw new WindowsHostFault("PEER_IDENTITY");using(var process=OpenProcess(0x1000,false,pid)){if(process.IsInvalid)throw new WindowsHostFault("PEER_IDENTITY");IntPtr token;if(!OpenProcessToken(process,8,out token))throw new WindowsHostFault("PEER_IDENTITY");try{using(var identity=new WindowsIdentity(token)){if(!Sid.Equals(identity.User))throw new WindowsHostFault("PEER_IDENTITY");}}finally{CloseHandle(token);}}}
  [StructLayout(LayoutKind.Sequential)]struct SecurityAttributes{public int Length;public IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)]public bool Inherit;}
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string s,uint revision,out IntPtr sd,out uint size);
  [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr h,int type,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
  [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetSecurityDescriptorControl(IntPtr sd,out ushort control,out uint revision);
  [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetFileType(SafeFileHandle file);
  [DllImport("advapi32.dll")]static extern int GetSecurityDescriptorLength(IntPtr sd);
  [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
  [DllImport("kernel32.dll",EntryPoint="CreateNamedPipeW",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafePipeHandle CreateNamedPipe(string name,uint open,uint mode,uint count,uint outSize,uint inSize,uint timeout,ref SecurityAttributes sa);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeInfo(SafePipeHandle h,out uint flags,out uint output,out uint input,out uint instances);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeClientProcessId(SafePipeHandle h,out uint pid);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafePipeHandle h,out uint pid);
  [DllImport("kernel32.dll",SetLastError=true)]static extern SafeFileHandle OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(SafeFileHandle h,uint access,out IntPtr token);
  [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,int information,IntPtr value,int length,out int needed);
 }
}
