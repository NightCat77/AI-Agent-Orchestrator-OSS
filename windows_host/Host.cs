using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Threading;
namespace Aao.WindowsHost {
 public static class Capabilities {
  public static readonly string[] B1={"system_info","os_version","disk_summary","list_processes","services_query","startup_items_query","installed_apps_query"};
  public static readonly string[] Control={"host_shutdown"};
  public static readonly string[] Implemented={"system_info","os_version","disk_summary","list_processes","services_query","startup_items_query","installed_apps_query","host_shutdown"};
  static bool Paged(string operation){return operation=="list_processes"||operation=="services_query"||operation=="startup_items_query"||operation=="installed_apps_query";}
  static Dictionary<string,object> ArgumentSchema(string operation){return Paged(operation)?Wire.Obj("kind","paged_v1","required",new object[]{"offset","limit"},"offset_min",0,"limit_min",1,"limit_max",32,"additional_properties",false):Wire.Obj("kind","empty_v1","required",new object[0],"additional_properties",false);}
  static Dictionary<string,object> ResultSchema(string operation){
   string kind;string[] required;
   switch(operation){
    case "system_info":kind="system_info_v1";required=new[]{"architecture","logical_processors","page_size","physical_memory_bytes","available_physical_memory_bytes","memory_load_percent","computer_name"};break;
    case "os_version":kind="os_version_v1";required=new[]{"available","source","caption","version","build_number","os_architecture"};break;
    case "disk_summary":kind="disk_summary_v1";required=new[]{"items","truncated","next_offset"};break;
    case "host_shutdown":kind="host_shutdown_v1";required=new[]{"shutting_down"};break;
    case "list_processes":kind="process_list_v1";required=new[]{"items","total_count","truncated","next_offset","partial","error_count"};break;
    case "services_query":kind="service_list_v1";required=new[]{"items","total_count","truncated","next_offset","partial","error_count"};break;
    case "startup_items_query":kind="startup_item_list_v1";required=new[]{"items","total_count","truncated","next_offset","partial","error_count"};break;
    case "installed_apps_query":kind="installed_app_list_v1";required=new[]{"items","total_count","truncated","next_offset","partial","error_count"};break;
    default:throw new WindowsHostFault("CAPABILITY_UNAVAILABLE");
   }
   return Wire.Obj("kind",kind,"required",required);
  }
  public static Dictionary<string,object>[] Definitions(){return B1.Concat(Control).Select(id=>Wire.Obj("operation_id",id,"argument_schema_version",1,"result_schema_version",1,"argument_schema",ArgumentSchema(id),"result_schema",ResultSchema(id),"effects",Wire.Obj("read",id!="host_shutdown","write",false,"process",id=="list_processes"||id=="host_shutdown","network",false),"max_input_bytes",512,"max_output_bytes",32768,"timeout_ms",10000,"cancellation_supported",false,"approval_required",false,"implemented",true)).ToArray();}
  public static void ValidateArguments(string operation,Dictionary<string,object> arguments){
   if(operation=="heartbeat"||operation=="system_info"||operation=="os_version"||operation=="disk_summary"||operation=="host_shutdown"){Wire.Keys(arguments);return;}
   if(!Paged(operation))throw new WindowsHostFault("CAPABILITY_UNAVAILABLE");
   Wire.Keys(arguments,"offset","limit");long offset=Wire.Integer(arguments,"offset"),limit=Wire.Integer(arguments,"limit");
   if(offset<0||offset>1000000||limit<1||limit>32)throw new WindowsHostFault("ARGUMENT_SCHEMA");
  }
  public static int Offset(Dictionary<string,object> arguments){return (int)Wire.Integer(arguments,"offset");}
  public static int Limit(Dictionary<string,object> arguments){return (int)Wire.Integer(arguments,"limit");}
  public static readonly Dictionary<string,object> Policy=Wire.Obj("version",1,"grants",new object[]{Wire.Obj("id","control","roles",new object[]{"WINDOWS"},"operations",new object[]{"heartbeat","system_info","os_version","disk_summary","list_processes","services_query","startup_items_query","installed_apps_query","host_shutdown"},"read_roots",new object[0],"write_roots",new object[0])});
  public static string PolicyDigest {get{return Wire.Hash(StrictJson.Bytes(Policy));}}
  public static string ManifestDigest {get{return Wire.Hash(StrictJson.Bytes(Definitions()));}}
 }
 public static class HostProtocol {
  public static Dictionary<string,object> Error(string code,string requestId=null,string sessionId=null){return Wire.Obj("protocol",Wire.Protocol,"session_id",sessionId,"request_id",requestId,"status",code=="TIMED_OUT"?"timed_out":"rejected","started_at",DateTime.UtcNow.ToString("o"),"finished_at",DateTime.UtcNow.ToString("o"),"result",Wire.Obj("error_code",code),"diagnostics",new object[]{code},"evidence",new object[0],"side_effects",new object[0],"execution_started",false,"host_version",Wire.HostVersion,"operation_version",1);}
  public static string SafeCode(Exception e){var f=e as WindowsHostFault;return f==null||!System.Text.RegularExpressions.Regex.IsMatch(f.Code??"","^[A-Z][A-Z0-9_]{1,63}$",System.Text.RegularExpressions.RegexOptions.CultureInvariant)?"INTERNAL_FAILURE":f.Code;}
  public static SessionAuth ServerAuth(NamedPipeServerStream pipe,byte[] authKey,string instance){var hello=StrictJson.Parse(Wire.Timed(Wire.ReadFrame(pipe),5000,pipe));Wire.Keys(hello,"protocol","client_nonce");if(Wire.Text(hello,"protocol",64)!=Wire.Protocol)throw new WindowsHostFault("PROTOCOL");var client=Wire.Base64(hello,"client_nonce",32);var session=new SessionAuth(authKey,client,Wire.Random(32),Wire.Random(16),DateTime.UtcNow.AddSeconds(30).Ticks);
   session.MetadataBytes=HandshakeMetadata.Create(instance);var challenge=Wire.Obj("protocol",Wire.Protocol,"client_nonce",Convert.ToBase64String(client),"host_nonce",Convert.ToBase64String(session.HostNonce),"session_id",Convert.ToBase64String(session.SessionId),"expires_at_ticks",session.Expiry,"host_version",Wire.HostVersion,"metadata_b64",Convert.ToBase64String(session.MetadataBytes),"proof",Convert.ToBase64String(session.Proof("server-proof")));
   Wire.Timed(Wire.WriteFrame(pipe,StrictJson.Bytes(challenge)),5000,pipe);var proof=StrictJson.Parse(Wire.Timed(Wire.ReadFrame(pipe),5000,pipe));Wire.Keys(proof,"client_proof");session.Check();if(!Wire.FixedEquals(Wire.Base64(proof,"client_proof",32),session.Proof("client-proof")))throw new WindowsHostFault("AUTH_INVALID");return session;}
  public static SessionAuth ClientAuth(NamedPipeClientStream pipe,byte[] authKey){var nonce=Wire.Random(32);Wire.Timed(Wire.WriteFrame(pipe,StrictJson.Bytes(Wire.Obj("protocol",Wire.Protocol,"client_nonce",Convert.ToBase64String(nonce)))),5000,pipe);var d=StrictJson.Parse(Wire.Timed(Wire.ReadFrame(pipe),5000,pipe));Wire.Keys(d,"protocol","client_nonce","host_nonce","session_id","expires_at_ticks","host_version","metadata_b64","proof");if(Wire.Text(d,"protocol",64)!=Wire.Protocol||Wire.Text(d,"host_version",32)!=Wire.HostVersion||!nonce.SequenceEqual(Wire.Base64(d,"client_nonce",32)))throw new WindowsHostFault("AUTH_INVALID");var session=new SessionAuth(authKey,nonce,Wire.Base64(d,"host_nonce",32),Wire.Base64(d,"session_id",16),Wire.Integer(d,"expires_at_ticks"));session.MetadataBytes=Wire.DecodeBase64(Wire.Text(d,"metadata_b64",21848),HandshakeMetadata.MaxBytes);session.Check();if(!Wire.FixedEquals(session.Proof("server-proof"),Wire.Base64(d,"proof",32)))throw new WindowsHostFault("AUTH_INVALID");HandshakeMetadata.Validate(session.MetadataBytes,session.Expiry);Wire.Timed(Wire.WriteFrame(pipe,StrictJson.Bytes(Wire.Obj("client_proof",Convert.ToBase64String(session.Proof("client-proof"))))),5000,pipe);return session;}
  public static void SendAuthenticated(Stream pipe,SessionAuth s,string kind,byte[] raw){s.Check();Wire.Timed(Wire.WriteFrame(pipe,StrictJson.Bytes(Wire.Obj("session_id",Convert.ToBase64String(s.SessionId),"seq",1,"mac",Convert.ToBase64String(s.Mac(kind,raw))))),5000,pipe);Wire.Timed(Wire.WriteFrame(pipe,raw),5000,pipe);}
  public static byte[] ReceiveAuthenticated(Stream pipe,SessionAuth s,string kind){var header=StrictJson.Parse(Wire.Timed(Wire.ReadFrame(pipe),5000,pipe));Wire.Keys(header,"session_id","seq","mac");if(Wire.Integer(header,"seq")!=1||!s.SessionId.SequenceEqual(Wire.Base64(header,"session_id",16)))throw new WindowsHostFault("REPLAY");var raw=Wire.Timed(Wire.ReadFrame(pipe),10000,pipe);var mac=Wire.Base64(header,"mac",32);if(kind=="request")s.AcceptRequest(raw,mac);else{s.Check();if(!Wire.FixedEquals(mac,s.Mac(kind,raw)))throw new WindowsHostFault("AUTH_INVALID");}return raw;}
 }
 public sealed class ControlAuthority {
  readonly bool role,grant,capability;
  public ControlAuthority(bool roleEnabled=true,bool grantActive=true,bool capabilityEnabled=true){role=roleEnabled;grant=grantActive;capability=capabilityEnabled;}
  public void Check(RequestContext request){if(!role||request.Role!="WINDOWS")throw new WindowsHostFault("ROLE_DENIED");if(!grant||request.GrantId!="control")throw new WindowsHostFault("GRANT_DENIED");if(!capability||(request.Operation!="heartbeat"&&!Capabilities.Implemented.Contains(request.Operation)))throw new WindowsHostFault("CAPABILITY_UNAVAILABLE");Capabilities.ValidateArguments(request.Operation,request.Arguments);}
 }
 public static class HostProgram {
  static string Instance;static bool stopping;
  public static int Main(string[] args){if(args.Length!=0){Console.Error.WriteLine("ARGUMENT_SCHEMA");return 2;}try{UserSecurity.EnsureRuntime();Instance=UserSecurity.InstanceId();byte[] master=UserSecurity.Secret(true);byte[] auth=Wire.Key(master,"session-auth"),journalKey=Wire.Key(master,"journal-auth");Array.Clear(master,0,master.Length);Console.CancelKeyPress+=(sender,e)=>{stopping=true;e.Cancel=false;};using(var journal=new Journal(UserSecurity.StatePath("journal.v1"),journalKey)){while(!stopping){string descriptor;uint flags;using(var pipe=UserSecurity.CreatePipe(out descriptor,out flags)){var wait=pipe.BeginWaitForConnection(null,null);pipe.EndWaitForConnection(wait);try{UserSecurity.VerifyPeer(pipe.SafePipeHandle,true);var session=HostProtocol.ServerAuth(pipe,auth,Instance);var raw=HostProtocol.ReceiveAuthenticated(pipe,session,"request");Dictionary<string,object> response;try{response=Execute(raw,session,journal,descriptor,flags);}catch(Exception e){string requestId=null;try{requestId=RequestContext.Parse(raw).RequestId;}catch{}response=HostProtocol.Error(HostProtocol.SafeCode(e),requestId,Convert.ToBase64String(session.SessionId));}HostProtocol.SendAuthenticated(pipe,session,"response",StrictJson.Bytes(response));if(ShouldStopAfterResponse(raw,response))stopping=true;}catch(Exception e){Console.Error.WriteLine(HostProtocol.SafeCode(e));}}}}return 0;}catch(Exception e){Console.Error.WriteLine(HostProtocol.SafeCode(e));return 1;}}
  internal static bool ShouldStopAfterResponse(byte[] raw,Dictionary<string,object> response){if(response==null||!response.ContainsKey("status")||(response["status"] as string)!="succeeded")return false;try{return RequestContext.Parse(raw).Operation=="host_shutdown";}catch{return false;}}
  internal static Dictionary<string,object> Execute(byte[] raw,SessionAuth session,Journal journal,string descriptor,uint flags,ControlAuthority authority=null){var request=RequestContext.Parse(raw);(authority??new ControlAuthority()).Check(request);Dictionary<string,object> saved;string prior=journal.Lookup(request.IdempotencyKey,request.RequestHash,out saved);if(prior=="CONFLICT")throw new WindowsHostFault("IDEMPOTENCY_CONFLICT");if(prior=="UNKNOWN_OUTCOME")throw new WindowsHostFault("UNKNOWN_OUTCOME");if(prior=="COMMITTED")return Wire.Obj("protocol",Wire.Protocol,"session_id",Convert.ToBase64String(session.SessionId),"request_id",request.RequestId,"status",saved["status"],"started_at",saved["started_at"],"finished_at",saved["finished_at"],"result",Wire.Obj("idempotent_replay",true,"prior_terminal_metadata",saved),"diagnostics",new object[0],"evidence",new object[]{Wire.Obj("journal_verified",true)},"side_effects",new object[0],"execution_started",saved["execution_started"],"host_version",Wire.HostVersion,"operation_version",1);
   request.CheckDeadline();
   string started=DateTime.UtcNow.ToString("o");bool health=journal.Healthy&&!journal.TailTruncated;
   Dictionary<string,object> result;
   if(request.Operation=="heartbeat")result=Wire.Obj("protocol_version",Wire.Protocol,"host_version",Wire.HostVersion,"host_instance_id",Instance,"host_pid",Process.GetCurrentProcess().Id,"authenticated_identity_sha256",UserSecurity.IdentityHash,"os_version",Environment.OSVersion.Version.ToString(),"process_start_time",Process.GetCurrentProcess().StartTime.ToUniversalTime().ToString("o"),"issued_at",started,"expires_at",new DateTime(session.Expiry,DateTimeKind.Utc).ToString("o"),"journal_health",journal.TailTruncated?"recovery_required":journal.Healthy?"healthy":"unhealthy","tail_truncated",journal.TailTruncated,"write_blocked",journal.WriteBlocked,"execution_enabled",health,"manifest_digest",Capabilities.ManifestDigest,"capabilities",Capabilities.Implemented.Cast<object>().ToArray(),"policy_digest",Capabilities.PolicyDigest,"granted_roots",new object[0],"limitations",new object[]{"Phase 4B1: seven read-only Windows inventory tools implemented; authenticated host_shutdown control available","Same-user malicious process isolation is not claimed"},"server_time",DateTime.UtcNow.ToString("o"));
   else if(request.Operation=="system_info")result=WindowsInventory.SystemInfo();
   else if(request.Operation=="os_version")result=WindowsInventory.OsVersion();
   else if(request.Operation=="disk_summary")result=WindowsInventory.DiskSummary();
   else if(request.Operation=="list_processes")result=WindowsInventory.ListProcesses(Capabilities.Offset(request.Arguments),Capabilities.Limit(request.Arguments));
   else if(request.Operation=="services_query")result=WindowsInventory.ServicesQuery(Capabilities.Offset(request.Arguments),Capabilities.Limit(request.Arguments));
   else if(request.Operation=="startup_items_query")result=WindowsInventory.StartupItemsQuery(Capabilities.Offset(request.Arguments),Capabilities.Limit(request.Arguments));
   else if(request.Operation=="installed_apps_query")result=WindowsInventory.InstalledAppsQuery(Capabilities.Offset(request.Arguments),Capabilities.Limit(request.Arguments));
   else if(request.Operation=="host_shutdown")result=Wire.Obj("shutting_down",true);
   else throw new WindowsHostFault("CAPABILITY_UNAVAILABLE");
   string finished=DateTime.UtcNow.ToString("o");var response=Wire.Obj("protocol",Wire.Protocol,"session_id",Convert.ToBase64String(session.SessionId),"request_id",request.RequestId,"status","succeeded","started_at",started,"finished_at",finished,"result",result,"diagnostics",new object[0],"evidence",new object[]{Wire.Obj("pipe_name",Wire.PipeName,"pipe_sddl_sha256",Wire.Hash(Wire.Bytes(descriptor)),"pipe_acl_user_only",true,"pipe_flags_hex",flags.ToString("x8"),"remote_clients_rejected",(flags&8)==8,"identity_verified",true)},"side_effects",request.Operation=="host_shutdown"?new object[]{Wire.Obj("type","host_shutdown","process_exit_code",0)}:new object[0],"execution_started",true,"host_version",Wire.HostVersion,"operation_version",1);
   if(health){journal.Record(request,"read","EXECUTING",Wire.Obj());journal.Record(request,"read","COMMITTED",Wire.Obj("status","succeeded","started_at",started,"finished_at",finished,"execution_started",true,"evidence_digest",Wire.Hash(StrictJson.Bytes(response))));}return response;
  }
 }
}
