using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

// Compiled ONLY by the operator installer. Never linked to Host/Bridge or exposed
// as a request operation. No owner/SACL/privilege changes, no elevation fallback.
namespace Aao.WindowsHostInstallation {
 public static class InstallerAcl {
  static SecurityIdentifier CurrentSid {get{using(var identity=WindowsIdentity.GetCurrent())return identity.User;}}
  static byte[] Descriptor(string path,uint information,out bool ownerMatch){
   IntPtr owner,group,dacl,sacl,sd;uint code=GetNamedSecurityInfoW(path,1,information,out owner,out group,out dacl,out sacl,out sd);
   if(code!=0)throw new InvalidOperationException("INSTALL_ACL_QUERY_"+code);
   try{if(sd==IntPtr.Zero||owner==IntPtr.Zero)throw new InvalidOperationException("INSTALL_OWNER_INVALID");
    ownerMatch=CurrentSid.Equals(new SecurityIdentifier(owner));
    int length=GetSecurityDescriptorLength(sd);if(length<=0||length>65536)throw new InvalidOperationException("INSTALL_DESCRIPTOR_INVALID");
    byte[] bytes=new byte[length];Marshal.Copy(sd,bytes,0,length);return bytes;
   }finally{if(sd!=IntPtr.Zero)LocalFree(sd);}
  }
  public static string Apply(string trustedOperatorPath,bool directory){
   if((File.GetAttributes(trustedOperatorPath)&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("INSTALL_REPARSE");
   bool ownerMatch;Descriptor(trustedOperatorPath,1,out ownerMatch);
   if(!ownerMatch)throw new InvalidOperationException("RUNTIME_OWNER_MISMATCH");
   AceFlags flags=directory?AceFlags.ContainerInherit|AceFlags.ObjectInherit:AceFlags.None;
   var acl=new RawAcl(2,1);acl.InsertAce(0,new CommonAce(flags,AceQualifier.AccessAllowed,0x1f01ff,CurrentSid,false,null));
   byte[] binary=new byte[acl.BinaryLength];acl.GetBinaryForm(binary,0);
   IntPtr buffer=Marshal.AllocHGlobal(binary.Length);uint code;
   try{Marshal.Copy(binary,0,buffer,binary.Length);
    code=SetNamedSecurityInfoW(trustedOperatorPath,1,0x80000004,IntPtr.Zero,IntPtr.Zero,buffer,IntPtr.Zero);
   }finally{Marshal.FreeHGlobal(buffer);}
   if(code!=0)throw new InvalidOperationException("INSTALL_DACL_APPLY_"+code);
   var actual=new RawSecurityDescriptor(Descriptor(trustedOperatorPath,5,out ownerMatch),0);
   if(!ownerMatch||(actual.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
      (actual.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||actual.DiscretionaryAcl==null||actual.DiscretionaryAcl.Count!=1)
    throw new InvalidOperationException("INSTALL_DACL_INVALID");
   var ace=actual.DiscretionaryAcl[0] as CommonAce;
   if(ace==null||ace.IsCallback||ace.IsInherited||ace.AceQualifier!=AceQualifier.AccessAllowed||
       ace.AceFlags!=flags||ace.AccessMask!=0x1f01ff||!CurrentSid.Equals(ace.SecurityIdentifier))
    throw new InvalidOperationException("INSTALL_DACL_INVALID");
   return "owner_match=true; native_return=0; protected=true; explicit_allow_aces=1; current_user_full_control=true; directory="+directory;
  }
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern uint GetNamedSecurityInfoW(string path,int type,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]static extern uint SetNamedSecurityInfoW(string path,int type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
  [DllImport("advapi32.dll")]static extern int GetSecurityDescriptorLength(IntPtr sd);
  [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr memory);
 }
}
