using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Aao.WindowsHost {
 // This exception is available only to fixed host bootstrap code. No grant,
 // operation argument, environment suffix, or client request selects it.
 internal static class RuntimeRootRules {
  internal static void LocalDos(string path) {
   if(String.IsNullOrEmpty(path)||path.Length<3||path.Length>2048||
      !((path[0]>='A'&&path[0]<='Z')||(path[0]>='a'&&path[0]<='z'))||
      path[1]!=':'||path[2]!='\\'||path.IndexOf('/')>=0)
    throw new WindowsHostFault("RUNTIME_ROOT_LOCAL_REQUIRED");
   string tail=path.Substring(3);
   if(tail.Length!=0)PathBoundary.RelativeSegments(tail);
  }
  internal static bool Check(string expected,string final,bool allowTransition,
      ulong expectedVolume,ulong volume,byte[] fileId,uint attributes) {
   LocalDos(expected);LocalDos(final);
   if((attributes&PathNative.ReparseAttribute)!=0)throw new WindowsHostFault("RUNTIME_REPARSE");
   if((attributes&PathNative.DirectoryAttribute)==0)throw new WindowsHostFault("RUNTIME_ROOT_TYPE");
   if(volume==0||(expectedVolume!=0&&volume!=expectedVolume)||fileId==null||
       fileId.Length!=16||fileId.All(b=>b==0))throw new WindowsHostFault("RUNTIME_ROOT_IDENTITY");
   bool alias=!String.Equals(expected,final,StringComparison.OrdinalIgnoreCase);
   if(alias&&!allowTransition)throw new WindowsHostFault("RUNTIME_ROOT_ALIAS_UNEXPECTED");
   return alias;
  }
  internal static void Match(string own,string peer) {
   if(!String.Equals(own,peer,StringComparison.Ordinal))
    throw new WindowsHostFault("RUNTIME_ROOT_IDENTITY_MISMATCH");
  }
 }
 internal sealed class TrustedRuntimeRoot : IDisposable {
  sealed class DirectoryPin : IDisposable {
   internal SafeFileHandle Handle;internal string Final;internal ulong Volume;
   internal byte[] FileId;
   public void Dispose(){if(Handle!=null){Handle.Dispose();Handle=null;}}
  }
  readonly List<DirectoryPin> pins=new List<DirectoryPin>();
  bool disposed;
  internal readonly string LogicalRuntimeRoot;
  internal string PhysicalRuntimeRoot {get;private set;}
  internal bool BootstrapVirtualized {get;private set;}
  internal string IdentityHash {get;private set;}
  internal string Volume {get;private set;}
  internal string FileId {get;private set;}
  internal static string LogicalRoot {get{return Path.Combine(
      Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
      "AI-Agent-Orchestrator","WindowsHost");}}
  private TrustedRuntimeRoot(){LogicalRuntimeRoot=LogicalRoot;}
  internal static TrustedRuntimeRoot Open(){var root=new TrustedRuntimeRoot();
   try{root.Initialize();return root;}catch{root.Dispose();throw;}}
  static string Join(string parent,string leaf){return parent.EndsWith("\\",StringComparison.Ordinal)?parent+leaf:parent+"\\"+leaf;}
  static string Hex(byte[] bytes){return String.Concat(bytes.Select(b=>b.ToString("x2")));}
  static string Final(SafeFileHandle h){var buffer=new StringBuilder(32768);
   uint size=PathNative.GetFinalPathNameByHandleW(h,buffer,(uint)buffer.Capacity,0);
   if(size==0||size>=buffer.Capacity)throw new WindowsHostFault("RUNTIME_ROOT_QUERY");
   string native=buffer.ToString();
   if(!native.StartsWith("\\\\?\\",StringComparison.Ordinal)||
       native.StartsWith("\\\\?\\UNC\\",StringComparison.OrdinalIgnoreCase))
    throw new WindowsHostFault("RUNTIME_ROOT_LOCAL_REQUIRED");
   string final=native.Substring(4);RuntimeRootRules.LocalDos(final);return final;
  }
  DirectoryPin OpenDirectory(string path,ulong volume,bool allowTransition){
   RuntimeRootRules.LocalDos(path);
   var handle=PathNative.CreateFileW("\\\\?\\"+path,PathNative.DirectoryPinAccess,
      PathNative.ShareRead|PathNative.ShareWrite,IntPtr.Zero,PathNative.OpenExisting,
      PathNative.BackupSemantics|PathNative.OpenReparsePoint,IntPtr.Zero);
   if(handle.IsInvalid){int error=System.Runtime.InteropServices.Marshal.GetLastWin32Error();handle.Dispose();var fault=new WindowsHostFault("RUNTIME_ROOT_OPEN");fault.Data["win32_error"]=error;fault.Data["stage"]="directory_pin_open";throw fault;}
   try{PathNative.HandleInformation attrs;PathNative.FileIdentity id;
    if(!PathNative.GetFileInformationByHandle(handle,out attrs)||
       !PathNative.GetFileInformationByHandleEx(handle,PathNative.FileIdInfo,out id,
          (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(PathNative.FileIdentity))))
     throw new WindowsHostFault("RUNTIME_ROOT_QUERY");
    string final=Final(handle);
    if(RuntimeRootRules.Check(path,final,allowTransition,volume,id.VolumeSerial,id.FileId,attrs.Attributes))
     BootstrapVirtualized=true;
    var pin=new DirectoryPin{Handle=handle,Final=final,Volume=id.VolumeSerial,FileId=id.FileId};
    pins.Add(pin);return pin;
   }catch{handle.Dispose();throw;}
  }
  void Initialize(){
   string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   RuntimeRootRules.LocalDos(local);
   string drive=Char.ToUpperInvariant(local[0])+":\\";
   if(new DriveInfo(drive).DriveType!=DriveType.Fixed)throw new WindowsHostFault("RUNTIME_ROOT_LOCAL_REQUIRED");
   DirectoryPin pin=OpenDirectory(drive,0,false);ulong volume=pin.Volume;
   string current=drive;
   foreach(string part in local.Substring(3).Split('\\')){
    current=Join(current,part);pin=OpenDirectory(current,volume,false);
   }
   // The trusted logical LocalAppData ancestors have all matched. Only these
   // two fixed suffixes may discover the single package virtualization boundary.
   bool transitioned=false;
   foreach(string leaf in new[]{"AI-Agent-Orchestrator","WindowsHost"}){
    current=Join(current,leaf);pin=OpenDirectory(current,volume,!transitioned);
    if(!String.Equals(pin.Final,current,StringComparison.OrdinalIgnoreCase))transitioned=true;
    current=pin.Final; // never reconstruct the logical suffix after discovery
   }
   PhysicalRuntimeRoot=pin.Final;Volume=pin.Volume.ToString("x16");FileId=Hex(pin.FileId);
   // Pin and validate ALL physical ancestors too, including any directories
   // inserted by virtualization. Ordinary strict canonical equality applies.
   current=Char.ToUpperInvariant(PhysicalRuntimeRoot[0])+":\\";
   OpenDirectory(current,volume,false);
   foreach(string part in PhysicalRuntimeRoot.Substring(3).Split('\\')){
    current=Join(current,part);OpenDirectory(current,volume,false);
   }
   IdentityHash=Wire.Hash(Wire.Tlv(Wire.Bytes("AAO-WH-RUNTIME-ROOT-V1"),
      Wire.Bytes(PhysicalRuntimeRoot),Wire.Bytes(Volume),Wire.Bytes(FileId)));
   Validate();
  }
  internal void Validate(){if(disposed)throw new WindowsHostFault("RUNTIME_ROOT_CLOSED");
   foreach(var pin in pins){PathNative.HandleInformation attrs;PathNative.FileIdentity id;
    if(!PathNative.GetFileInformationByHandle(pin.Handle,out attrs)||
       !PathNative.GetFileInformationByHandleEx(pin.Handle,PathNative.FileIdInfo,out id,
          (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(PathNative.FileIdentity))))
     throw new WindowsHostFault("RUNTIME_ROOT_QUERY");
    RuntimeRootRules.Check(pin.Final,Final(pin.Handle),false,pin.Volume,id.VolumeSerial,id.FileId,attrs.Attributes);
    if(!pin.FileId.SequenceEqual(id.FileId))throw new WindowsHostFault("RUNTIME_ROOT_IDENTITY_MISMATCH");
   }
  }
  internal string StatePath(string leaf){
   if(leaf!="auth.dpapi"&&leaf!="journal.v1"&&leaf!="host-instance.txt"&&leaf!="local-policy.json")
    throw new WindowsHostFault("RUNTIME_STATE_NAME");
   Validate();return Join(PhysicalRuntimeRoot,leaf);
  }
  internal SafeFileHandle OpenOwnedFile(string path,string fixedName){Validate();
   if(fixedName!="auth.dpapi"&&fixedName!="host-instance.txt"&&fixedName!="journal.v1"&&
       fixedName!="local-policy.json"&&fixedName!="WindowsHost.exe"&&
       fixedName!="WindowsHostBridge.exe"&&fixedName!="WindowsHostTests.exe")
    throw new WindowsHostFault("RUNTIME_STATE_NAME");
   string physical=Join(PhysicalRuntimeRoot,fixedName),logical=Join(LogicalRuntimeRoot,fixedName);
   if(!String.Equals(path,physical,StringComparison.OrdinalIgnoreCase)&&
       !String.Equals(path,logical,StringComparison.OrdinalIgnoreCase))throw new WindowsHostFault("RUNTIME_LOCATION");
   var handle=PathNative.CreateFileW("\\\\?\\"+path,PathNative.ReadAttributes|0x20000,PathNative.ShareRead,
      IntPtr.Zero,PathNative.OpenExisting,PathNative.OpenReparsePoint,IntPtr.Zero);
   if(handle.IsInvalid){handle.Dispose();throw new WindowsHostFault("RUNTIME_FILE_OPEN");}
   try{PathNative.HandleInformation attrs;PathNative.FileIdentity id;
    if(!PathNative.GetFileInformationByHandle(handle,out attrs)||
       !PathNative.GetFileInformationByHandleEx(handle,PathNative.FileIdInfo,out id,
          (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(PathNative.FileIdentity))))
     throw new WindowsHostFault("RUNTIME_ROOT_QUERY");
    if((attrs.Attributes&(PathNative.ReparseAttribute|PathNative.DirectoryAttribute))!=0||attrs.Links!=1)
     throw new WindowsHostFault("RUNTIME_FILE_ALIAS");
    if(id.VolumeSerial.ToString("x16")!=Volume||!String.Equals(Final(handle),physical,StringComparison.OrdinalIgnoreCase))
     throw new WindowsHostFault("RUNTIME_ROOT_IDENTITY_MISMATCH");
    Validate();return handle;
   }catch{handle.Dispose();throw;}
  }
  internal Dictionary<string,object> PrivateEvidence(){Validate();return Wire.Obj(
    "bootstrap_virtualized",BootstrapVirtualized,"logical_runtime_root",LogicalRuntimeRoot,
    "physical_runtime_root",PhysicalRuntimeRoot,"volume",Volume,"file_id",FileId,"identity_sha256",IdentityHash);}
  public void Dispose(){if(disposed)return;disposed=true;foreach(var pin in pins)pin.Dispose();pins.Clear();}
 }
}
