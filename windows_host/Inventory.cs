using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Management;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace Aao.WindowsHost {
 // Read-only inventory. Native handles are never granted mutation/VM-read rights.
 public static class WindowsInventory {
  private static readonly object ProcessSnapshotSync=new object();
  private static List<object> ProcessSnapshotItems;
  private static long ProcessSnapshotErrorCount;
  internal const uint ProcessQueryLimitedInformation=0x1000;
  internal const uint ScManagerEnumerateService=0x0004;
  internal const string OsQuery="SELECT Caption,Version,BuildNumber,OSArchitecture FROM Win32_OperatingSystem";
  internal static string Bounded(string value,int limit){if(value==null)return null;if(value.Length<=limit)return value;int n=limit;if(n>0&&char.IsHighSurrogate(value[n-1]))n--;return value.Substring(0,n);}
  static long Number(ulong value){if(value>long.MaxValue)throw new WindowsHostFault("INVENTORY_RANGE");return(long)value;}
  static void NativeFailure(string code){throw new WindowsHostFault(code);}
  static string Architecture(ushort code){switch(code){case 0:return "x86";case 5:return "ARM";case 9:return "x64";case 12:return "ARM64";case 6:return "IA64";default:return "unknown";}}
  public static Dictionary<string,object> SystemInfo(){NativeSystem info;GetNativeSystemInfo(out info);var memory=new MemoryStatus();memory.Length=(uint)Marshal.SizeOf(typeof(MemoryStatus));if(!GlobalMemoryStatusEx(ref memory))NativeFailure("SYSTEM_INFO_UNAVAILABLE");var name=new StringBuilder(256);uint count=256;if(!GetComputerNameExW(5,name,ref count))NativeFailure("COMPUTER_NAME_UNAVAILABLE");return Wire.Obj("architecture",Architecture(info.Architecture),"logical_processors",(long)info.Processors,"page_size",(long)info.PageSize,"physical_memory_bytes",Number(memory.TotalPhysical),"available_physical_memory_bytes",Number(memory.AvailablePhysical),"memory_load_percent",(long)memory.Load,"computer_name",Bounded(name.ToString(),255));}
  public static Dictionary<string,object> OsVersion(){
   try{var options=new ConnectionOptions();options.Timeout=TimeSpan.FromSeconds(2);var scope=new ManagementScope(@"\\.\root\cimv2",options);scope.Connect();var enumeration=new EnumerationOptions{ReturnImmediately=false,Rewindable=false,Timeout=TimeSpan.FromSeconds(2)};
    using(var search=new ManagementObjectSearcher(scope,new ObjectQuery(OsQuery),enumeration))using(var rows=search.Get()){
     Dictionary<string,object> result=null;int count=0;foreach(ManagementObject row in rows){using(row){if(++count>1)throw new WindowsHostFault("OS_VERSION_UNAVAILABLE");result=Wire.Obj("available",true,"source","local_root_cimv2_Win32_OperatingSystem","caption",Bounded(row["Caption"] as string,256),"version",Bounded(row["Version"] as string,64),"build_number",Bounded(row["BuildNumber"] as string,32),"os_architecture",Bounded(row["OSArchitecture"] as string,64));}}
     if(result==null||String.IsNullOrEmpty(result["caption"] as string)||String.IsNullOrEmpty(result["version"] as string)||String.IsNullOrEmpty(result["build_number"] as string)||String.IsNullOrEmpty(result["os_architecture"] as string))throw new WindowsHostFault("OS_VERSION_UNAVAILABLE");return result;
    }
   }catch(WindowsHostFault){throw;}catch{throw new WindowsHostFault("OS_VERSION_UNAVAILABLE");}
  }
  public static Dictionary<string,object> EnvironmentSummary(){UserSecurity.RequireNotElevated();return Wire.Obj("identity_sha256",UserSecurity.IdentityHash,"is_64_bit_process",Environment.Is64BitProcess,"is_64_bit_os",Environment.Is64BitOperatingSystem,"culture",Bounded(CultureInfo.CurrentCulture.Name,64),"ui_culture",Bounded(CultureInfo.CurrentUICulture.Name,64),"timezone",Bounded(TimeZoneInfo.Local.Id,128),"clr_version",Bounded(Environment.Version.ToString(),64),"user_interactive",Environment.UserInteractive,"elevated",false);}
  public static Dictionary<string,object> DiskSummary(){var drives=new StringBuilder(512);uint length=GetLogicalDriveStringsW((uint)drives.Capacity,drives);if(length==0||length>=drives.Capacity)NativeFailure("DISK_ENUMERATION_UNAVAILABLE");var result=new List<object>();foreach(string root in drives.ToString().Split(new[]{'\0'},StringSplitOptions.RemoveEmptyEntries)){if(root.Length!=3||root[1]!=':'||root[2]!='\\')throw new WindowsHostFault("DISK_ENUMERATION_UNAVAILABLE");uint type=GetDriveTypeW(root);if(type==4){result.Add(Wire.Obj("root",root,"drive_type","remote","accessible",false,"error_code","REMOTE_DRIVE_SKIPPED"));continue;}if(type!=2&&type!=3&&type!=5&&type!=6){result.Add(Wire.Obj("root",root,"drive_type","unknown","accessible",false,"error_code","DRIVE_UNAVAILABLE"));continue;}ulong available,total,free;uint serial,maxComponent,flags;var fs=new StringBuilder(32);bool space=GetDiskFreeSpaceExW(root,out available,out total,out free);bool volume=GetVolumeInformationW(root,null,0,out serial,out maxComponent,out flags,fs,(uint)fs.Capacity);var item=Wire.Obj("root",root,"drive_type",type==2?"removable":type==3?"fixed":type==5?"cdrom":"ramdisk","accessible",space&&volume,"total_bytes",space?(object)Number(total):null,"free_bytes",space?(object)Number(free):null,"available_bytes",space?(object)Number(available):null,"filesystem",volume?Bounded(fs.ToString(),31):null,"volume_serial",volume?(object)(long)serial:null);if(!space||!volume)item["error_code"]="DRIVE_QUERY_UNAVAILABLE";result.Add(item);if(result.Count>26)NativeFailure("DISK_ENUMERATION_UNAVAILABLE");}return Wire.Obj("items",result.ToArray(),"truncated",false,"next_offset",null);}
  public static Dictionary<string,object> ProcessInfo(int pid){if(pid<1)throw new WindowsHostFault("ARGUMENT_SCHEMA");IntPtr handle=OpenProcess(ProcessQueryLimitedInformation,false,(uint)pid);if(handle==IntPtr.Zero)return Wire.Obj("pid",pid,"accessible",false,"error_code",Marshal.GetLastWin32Error()==5?"ACCESS_DENIED":"PROCESS_UNAVAILABLE");try{var path=new StringBuilder(2048);uint size=(uint)path.Capacity;bool image=QueryFullProcessImageNameW(handle,0,path,ref size);FileTime created,exit,kernel,user;bool times=GetProcessTimes(handle,out created,out exit,out kernel,out user);uint exitCode;bool exitAvailable=GetExitCodeProcess(handle,out exitCode);var counters=new MemoryCounters();counters.Size=(uint)Marshal.SizeOf(typeof(MemoryCounters));bool memory=GetProcessMemoryInfo(handle,ref counters,counters.Size);return Wire.Obj("pid",pid,"accessible",true,"image_path",image?Bounded(path.ToString(),2047):null,"start_time_utc",times?FileDate(created):null,"kernel_time_100ns",times?(object)Number(kernel.Value):null,"user_time_100ns",times?(object)Number(user.Value):null,"working_set_bytes",memory?(object)Number(counters.WorkingSet.ToUInt64()):null,"exit_code",exitAvailable&&exitCode!=259?(object)(long)exitCode:null,"running",exitAvailable?(object)(exitCode==259):null);}finally{CloseHandle(handle);}}
  static Dictionary<string,object> Page(List<object> items,int offset,int limit,bool partial,long errorCount){
   if(offset<0||limit<1||limit>32)throw new WindowsHostFault("ARGUMENT_SCHEMA");
   object[] selected=items.Skip(offset).Take(limit).ToArray();
   long next=(long)offset+selected.Length;
   bool truncated=next<items.Count;
   return Wire.Obj("items",selected,"total_count",(long)items.Count,"truncated",truncated,"next_offset",truncated?(object)next:null,"partial",partial,"error_count",errorCount);
  }
  public static Dictionary<string,object> ListProcesses(int offset,int limit){
   lock(ProcessSnapshotSync){
    if(offset==0||ProcessSnapshotItems==null){
     var names=new Dictionary<int,string>();
     foreach(Process process in Process.GetProcesses()){
      using(process){
       int pid=process.Id;string name=null;
       try{name=process.ProcessName;}catch{}
       if(!names.ContainsKey(pid))names.Add(pid,name);
      }
     }
     var items=new List<object>();long errors=0;
     foreach(var process in names.OrderBy(x=>x.Key)){
      int pid=process.Key;string name=process.Value;Dictionary<string,object> item;
      try{
       if(pid==0)item=Wire.Obj("pid",0,"process_name",name,"accessible",false,"error_code","PROCESS_IDLE");
       else{
        item=ProcessInfo(pid);item["process_name"]=name;
        if((bool)item["accessible"])item["image_path"]=Bounded(item["image_path"] as string,512);
        else errors++;
       }
      }catch{
       item=Wire.Obj("pid",pid,"process_name",name,"accessible",false,"error_code","PROCESS_UNAVAILABLE");errors++;
      }
      items.Add(item);
     }
     ProcessSnapshotItems=items;
     ProcessSnapshotErrorCount=errors;
    }
    return Page(ProcessSnapshotItems,offset,limit,ProcessSnapshotErrorCount>0,ProcessSnapshotErrorCount);
   }
  }
  public static Dictionary<string,object> ServicesQuery(int offset,int limit){
   var items=new List<object>();
   try{
    var options=new ConnectionOptions();options.Timeout=TimeSpan.FromSeconds(2);
    var scope=new ManagementScope(@"\\.\root\cimv2",options);scope.Connect();
    var enumeration=new EnumerationOptions{ReturnImmediately=false,Rewindable=false,Timeout=TimeSpan.FromSeconds(2)};
    using(var search=new ManagementObjectSearcher(scope,new ObjectQuery("SELECT Name,DisplayName,State,StartMode,ProcessId FROM Win32_Service"),enumeration))
    using(var rows=search.Get()){
     foreach(ManagementObject row in rows){using(row){
      long pid=Convert.ToInt64(row["ProcessId"],CultureInfo.InvariantCulture);
      if(pid<0)throw new WindowsHostFault("SERVICES_QUERY_UNAVAILABLE");
      items.Add(Wire.Obj("service_name",Bounded(row["Name"] as string,256),"display_name",Bounded(row["DisplayName"] as string,512),"state",Bounded(row["State"] as string,64),"start_mode",Bounded(row["StartMode"] as string,64),"process_id",pid));
     }}
    }
   }catch{throw new WindowsHostFault("SERVICES_QUERY_UNAVAILABLE");}
   items=items.OrderBy(x=>(string)((Dictionary<string,object>)x)["service_name"],StringComparer.OrdinalIgnoreCase).ToList();
   return Page(items,offset,limit,false,0);
  }
  static void StartupRegistry(List<object> items,RegistryKey hive,string path,string scope,string view,ref int opened,ref long errors){
   try{
    using(var key=hive.OpenSubKey(path,false)){
     if(key==null){errors++;return;}
     opened++;
     foreach(string name in key.GetValueNames()){
      object value=key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
      items.Add(Wire.Obj("source","registry_run","scope",scope,"registry_view",view,"name",Bounded(name,512),"command",Bounded(Convert.ToString(value,CultureInfo.InvariantCulture),2048),"location",Bounded(key.Name,1024)));
     }
    }
   }catch{errors++;}
  }
  static void StartupFolder(List<object> items,Environment.SpecialFolder folder,string scope,ref int opened,ref long errors){
   try{
    string location=Environment.GetFolderPath(folder);
    string[] entries=System.IO.Directory.GetFileSystemEntries(location);
    opened++;
    foreach(string entry in entries){
     string full=System.IO.Path.GetFullPath(entry);
     items.Add(Wire.Obj("source","startup_folder","scope",scope,"registry_view",null,"name",Bounded(System.IO.Path.GetFileName(full),512),"command",Bounded(full,2048),"location",Bounded(location,1024)));
    }
   }catch{errors++;}
  }
  public static Dictionary<string,object> StartupItemsQuery(int offset,int limit){
   var items=new List<object>();long errors=0;int opened=0;
   StartupRegistry(items,Registry.CurrentUser,@"Software\Microsoft\Windows\CurrentVersion\Run","user","default",ref opened,ref errors);
   StartupRegistry(items,Registry.LocalMachine,@"Software\Microsoft\Windows\CurrentVersion\Run","machine","64",ref opened,ref errors);
   StartupRegistry(items,Registry.LocalMachine,@"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run","machine","32",ref opened,ref errors);
   StartupFolder(items,Environment.SpecialFolder.Startup,"user",ref opened,ref errors);
   StartupFolder(items,Environment.SpecialFolder.CommonStartup,"machine",ref opened,ref errors);
   if(opened==0)throw new WindowsHostFault("STARTUP_QUERY_UNAVAILABLE");
   items=items.OrderBy(x=>(string)((Dictionary<string,object>)x)["source"],StringComparer.OrdinalIgnoreCase).ThenBy(x=>(string)((Dictionary<string,object>)x)["scope"],StringComparer.OrdinalIgnoreCase).ThenBy(x=>(string)((Dictionary<string,object>)x)["name"],StringComparer.OrdinalIgnoreCase).ToList();
   return Page(items,offset,limit,errors>0,errors);
  }
  static void UninstallRoot(List<object> items,RegistryHive hive,RegistryView view,string scope,string viewName,ref int opened,ref long errors){
   try{
    using(var baseKey=RegistryKey.OpenBaseKey(hive,view))
    using(var root=baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",false)){
     if(root==null){errors++;return;}
     opened++;
     foreach(string name in root.GetSubKeyNames()){
      try{
       using(var key=root.OpenSubKey(name,false)){
        if(key==null){errors++;continue;}
        string display=key.GetValue("DisplayName",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        if(String.IsNullOrWhiteSpace(display))continue;
        items.Add(Wire.Obj("name",Bounded(display,512),"version",Bounded(key.GetValue("DisplayVersion",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,128),"publisher",Bounded(key.GetValue("Publisher",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,256),"install_location",Bounded(key.GetValue("InstallLocation",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,1024),"install_date",Bounded(key.GetValue("InstallDate",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,32),"scope",scope,"registry_view",viewName,"registry_key",Bounded(name,512)));
       }
      }catch{errors++;}
     }
    }
   }catch{errors++;}
  }
  public static Dictionary<string,object> InstalledAppsQuery(int offset,int limit){
   var items=new List<object>();long errors=0;int opened=0;
   UninstallRoot(items,RegistryHive.LocalMachine,RegistryView.Registry64,"machine","64",ref opened,ref errors);
   UninstallRoot(items,RegistryHive.LocalMachine,RegistryView.Registry32,"machine","32",ref opened,ref errors);
   UninstallRoot(items,RegistryHive.CurrentUser,RegistryView.Registry64,"user","64",ref opened,ref errors);
   UninstallRoot(items,RegistryHive.CurrentUser,RegistryView.Registry32,"user","32",ref opened,ref errors);
   if(opened==0)throw new WindowsHostFault("INSTALLED_APPS_QUERY_UNAVAILABLE");
   items=items.OrderBy(x=>(string)((Dictionary<string,object>)x)["name"],StringComparer.OrdinalIgnoreCase).ThenBy(x=>(string)((Dictionary<string,object>)x)["version"],StringComparer.OrdinalIgnoreCase).ThenBy(x=>(string)((Dictionary<string,object>)x)["scope"],StringComparer.OrdinalIgnoreCase).ThenBy(x=>(string)((Dictionary<string,object>)x)["registry_view"],StringComparer.OrdinalIgnoreCase).ToList();
   return Page(items,offset,limit,errors>0,errors);
  }
  static string FileDate(FileTime value){try{return DateTime.FromFileTimeUtc((long)value.Value).ToString("o",CultureInfo.InvariantCulture);}catch{return null;}}
  [StructLayout(LayoutKind.Sequential)]struct NativeSystem{public ushort Architecture,Reserved;public uint PageSize;public IntPtr MinimumAddress,MaximumAddress,ProcessorMask;public uint Processors,ProcessorType,AllocationGranularity;public ushort Level,Revision;}
  [StructLayout(LayoutKind.Sequential)]struct MemoryStatus{public uint Length,Load;public ulong TotalPhysical,AvailablePhysical,TotalPageFile,AvailablePageFile,TotalVirtual,AvailableVirtual,AvailableExtendedVirtual;}
  [StructLayout(LayoutKind.Sequential)]struct FileTime{public uint Low,High;public ulong Value{get{return((ulong)High<<32)|Low;}}}
  [StructLayout(LayoutKind.Sequential)]struct MemoryCounters{public uint Size,PageFaultCount;public UIntPtr PeakWorkingSet,WorkingSet,QuotaPeakPagedPool,QuotaPagedPool,QuotaPeakNonPagedPool,QuotaNonPagedPool,PagefileUsage,PeakPagefileUsage;}
  [DllImport("kernel32.dll")]static extern void GetNativeSystemInfo(out NativeSystem info);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GlobalMemoryStatusEx(ref MemoryStatus memory);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool GetComputerNameExW(int format,StringBuilder value,ref uint length);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern uint GetLogicalDriveStringsW(uint length,StringBuilder buffer);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern uint GetDriveTypeW(string root);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool GetDiskFreeSpaceExW(string root,out ulong available,out ulong total,out ulong free);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool GetVolumeInformationW(string root,StringBuilder label,uint labelSize,out uint serial,out uint maximum,out uint flags,StringBuilder filesystem,uint filesystemSize);
  [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryFullProcessImageNameW(IntPtr handle,uint flags,StringBuilder image,ref uint size);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr handle,out FileTime created,out FileTime exited,out FileTime kernel,out FileTime user);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
  [DllImport("psapi.dll",SetLastError=true)]static extern bool GetProcessMemoryInfo(IntPtr handle,ref MemoryCounters counters,uint size);
  [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
 }
}
