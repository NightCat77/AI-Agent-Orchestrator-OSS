using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text.RegularExpressions;
namespace Aao.WindowsHost {
 public static class HandshakeMetadata {
  public const int MaxBytes=16384;
  static string Bounded(Dictionary<string,object> d,string key,int max){string value=Wire.Text(d,key,max);if(Wire.Bytes(value).Length>max)throw new WindowsHostFault("AUTH_METADATA");return value;}
  static void Hash(Dictionary<string,object>d,string key){if(!Regex.IsMatch(Wire.Text(d,key,64),"^[0-9a-f]{64}$",RegexOptions.CultureInvariant))throw new WindowsHostFault("AUTH_METADATA");}
  static List<object> Array(Dictionary<string,object>d,string key,int max){object v;var a=d.TryGetValue(key,out v)?v as List<object>:null;if(a==null||a.Count>max)throw new WindowsHostFault("AUTH_METADATA");return a;}
  public static byte[] Create(string instance){return StrictJson.Bytes(Wire.Obj("metadata_version",1,"runtime_root_identity_sha256",UserSecurity.Runtime.IdentityHash,"host_instance_id",instance,"host_version",Wire.HostVersion,"host_binary_sha256",Wire.Hash(File.ReadAllBytes(System.Reflection.Assembly.GetExecutingAssembly().Location)),"principal_sid",UserSecurity.Sid.Value,"windows_version",Environment.OSVersion.Version.ToString(),"issued_at_utc_ticks",DateTime.UtcNow.Ticks,"manifest_sha256",Capabilities.ManifestDigest,"policy_sha256",Capabilities.PolicyDigest,"granted_roots",new object[0],"limitations",new object[]{"Phase 4B1: seven read-only Windows inventory tools implemented; authenticated host_shutdown control available","Same-user malicious process isolation is not claimed"},"implemented_capabilities",Capabilities.Implemented.Cast<object>().ToArray()));}
  public static Dictionary<string,object> Validate(byte[] raw,long expiry){if(raw.Length==0||raw.Length>MaxBytes)throw new WindowsHostFault("AUTH_METADATA");var d=StrictJson.Parse(raw);Wire.Keys(d,"runtime_root_identity_sha256","metadata_version","host_instance_id","host_version","host_binary_sha256","principal_sid","windows_version","issued_at_utc_ticks","manifest_sha256","policy_sha256","granted_roots","limitations","implemented_capabilities");if(Wire.Integer(d,"metadata_version")!=1||Bounded(d,"host_version",128)!=Wire.HostVersion)throw new WindowsHostFault("AUTH_METADATA");Guid guid;string id=Wire.Text(d,"host_instance_id",36);if(!Guid.TryParseExact(id,"D",out guid)||guid.ToString("D")!=id)throw new WindowsHostFault("AUTH_METADATA");Hash(d,"runtime_root_identity_sha256");RuntimeRootRules.Match(UserSecurity.Runtime.IdentityHash,Wire.Text(d,"runtime_root_identity_sha256",64));Hash(d,"host_binary_sha256");Hash(d,"manifest_sha256");Hash(d,"policy_sha256");string sid=Bounded(d,"principal_sid",256);try{if(new SecurityIdentifier(sid).Value!=sid||!UserSecurity.Sid.Equals(new SecurityIdentifier(sid)))throw new Exception();}catch{throw new WindowsHostFault("AUTH_METADATA");}Bounded(d,"windows_version",256);long issued=Wire.Integer(d,"issued_at_utc_ticks"),now=DateTime.UtcNow.Ticks;if(issued>now+TimeSpan.FromSeconds(2).Ticks||issued<now-TimeSpan.FromSeconds(30).Ticks||issued>expiry)throw new WindowsHostFault("AUTH_METADATA");
   foreach(object value in Array(d,"granted_roots",32)){var root=value as Dictionary<string,object>;if(root==null)throw new WindowsHostFault("AUTH_METADATA");Wire.Keys(root,"root_id","read","write","identity_sha256");Bounded(root,"root_id",128);if(!(root["read"] is bool)||!(root["write"] is bool))throw new WindowsHostFault("AUTH_METADATA");Hash(root,"identity_sha256");}
   foreach(object value in Array(d,"limitations",32)){if(!(value is string)||Wire.Bytes((string)value).Length>512)throw new WindowsHostFault("AUTH_METADATA");}
   var caps=Array(d,"implemented_capabilities",64);if(caps.Count!=8||caps.Any(x=>!(x is string))||!caps.Cast<string>().OrderBy(x=>x,StringComparer.Ordinal).SequenceEqual(new[]{"disk_summary","host_shutdown","installed_apps_query","list_processes","os_version","services_query","startup_items_query","system_info"})||((List<object>)d["granted_roots"]).Count!=0)throw new WindowsHostFault("CAPABILITY_UNAVAILABLE");return d;
  }
 }
}
