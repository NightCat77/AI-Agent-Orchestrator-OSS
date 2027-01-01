using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;
namespace Aao.WindowsHost {
 public static partial class HostTests {
  public static int RunPrivateFiles(){int n=0;string sid=UserSecurity.Sid.Value;
   var valid=new RawSecurityDescriptor("O:"+sid+"D:P(A;;FA;;;"+sid+")");
   UserSecurity.ValidatePrivateDescriptor(valid,true);n++;
   foreach(string descriptor in new[]{
      "O:S-1-1-0D:P(A;;FA;;;"+sid+")",
      "O:"+sid+"D:(A;;FA;;;"+sid+")",
      "O:"+sid+"D:P(A;;FA;;;"+sid+")(A;;FR;;;WD)",
      "O:"+sid+"D:P(A;ID;FA;;;"+sid+")",
      "O:"+sid+"D:P(A;;FA;;;WD)",
      "O:"+sid+"D:P(D;;FA;;;"+sid+")",
      "O:"+sid+"D:P(A;;FR;;;"+sid+")"}){
    var parsed=new RawSecurityDescriptor(descriptor);
    RuntimeExpect(()=>UserSecurity.ValidatePrivateDescriptor(parsed,(parsed.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0),"PRIVATE_FILE_SECURITY_INVALID");n++;
   }
   var attrs=new PathNative.HandleInformation{Attributes=0x80,Links=1};
   var identity=new PathNative.FileIdentity{VolumeSerial=1,FileId=Enumerable.Repeat((byte)1,16).ToArray()};
   var reparse=attrs;reparse.Attributes=0x480;
   RuntimeExpect(()=>UserSecurity.ValidatePrivateFileMetadata(1,reparse,identity),"PRIVATE_FILE_SECURITY_INVALID");n++;
   var dir=attrs;dir.Attributes=0x10;
   RuntimeExpect(()=>UserSecurity.ValidatePrivateFileMetadata(1,dir,identity),"PRIVATE_FILE_SECURITY_INVALID");n++;
   RuntimeExpect(()=>UserSecurity.ValidatePrivateFileMetadata(3,attrs,identity),"PRIVATE_FILE_SECURITY_INVALID");n++;
   string path=Path.Combine(EvidenceRoot,"exclusive-private.v1");
   using(var stream=new FileStream(path,FileMode.CreateNew,FileSystemRights.Read|FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,UserSecurity.FileAcl())){
    stream.WriteByte(0);stream.Flush(true);
    var actual=UserSecurity.VerifyPrivateHandle(stream.SafeFileHandle);
    ProtocolAssert(((string)actual["file_id"]).Length==32,"exclusive_handle_has_real_identity");n++;
    // FileShare.None excludes every second pathname open while this succeeds.
    // The verifier must therefore use only the already opened handle.
   }
   UserSecurity.VerifyPrivateFile(path);n++;
   string alias=Path.Combine(EvidenceRoot,"exclusive-private-alias.v1");
   ProtocolAssert(CreateHardLinkW(alias,path,IntPtr.Zero),"private_journal_real_hard_link_fixture");
   RuntimeExpect(()=>UserSecurity.VerifyPrivateFile(path),"PRIVATE_FILE_SECURITY_INVALID");n++;
   File.Delete(alias);
   using(var directory=PathNative.CreateFileW("\\\\?\\"+EvidenceRoot,PathNative.ReadAttributes|0x20000,
      PathNative.ShareRead|PathNative.ShareWrite,IntPtr.Zero,PathNative.OpenExisting,
      PathNative.OpenReparsePoint|PathNative.BackupSemantics,IntPtr.Zero)){
    ProtocolAssert(!directory.IsInvalid,"directory_journal_fixture_open");
    RuntimeExpect(()=>UserSecurity.VerifyPrivateHandle(directory),"PRIVATE_FILE_SECURITY_INVALID");n++;
   }
   return n;
  }
 }
}
