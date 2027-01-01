using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Principal;
using System.Threading.Tasks;
namespace Aao.WindowsHost {
 public static partial class HostTests {
  static void ProtocolAssert(bool condition,string name){if(!condition)throw new Exception("TEST_FAILED:"+name);}
  static void ProtocolDeny(Action run,string name){try{run();}catch(WindowsHostFault){return;}throw new Exception("TEST_FAILED:"+name);}
  static void ProtocolDenyCode(Action run,string code,string name){try{run();}catch(WindowsHostFault e){ProtocolAssert(e.Code==code,name+"_code");return;}throw new Exception("TEST_FAILED:"+name);}
  static SessionAuth ProtocolSession(byte[] key,byte[] client,byte[] host,byte[] sid,long expiry){return new SessionAuth(key,client,host,sid,expiry){MetadataBytes=Wire.Bytes("{}")};}
  public static string EvidenceRoot;
  public static int RunProtocol(){int n=0;UserSecurity.RequireNotElevated();
   var d=Wire.Obj("a",1,"b",new object[]{true,null,"\ud83d\ude00"});var raw=StrictJson.Bytes(d);ProtocolAssert((long)StrictJson.Parse(raw)["a"]==1,"json_valid");n++;
   foreach(string s in new[]{"{\"a\":1,\"a\":2}","{}{}","{\"a\":1.1}","{\"a\":01}","{\"a\":NaN}","{\"a\":1e2}","{\"a\":\"\\ud800\"}","{\"a\":\"\\udc00\"}","[]","{\"a\":9223372036854775808}","{\"a\":\"x\n\"}","{\"a\":"+new string('[',17)+"0"+new string(']',17)+"}"}){ProtocolDeny(()=>StrictJson.Parse(Wire.Bytes(s)),"strict_json_negative");n++;}
   ProtocolDeny(()=>StrictJson.Parse(new byte[]{123,34,0xc0,0xaf,34,58,49,125}),"bad_utf8");n++;
   ProtocolDeny(()=>Wire.Size(new byte[]{0,1,0,1}),"oversized_frame");n++;
   byte[] frame=Wire.Bytes("{}");using(var stream=new MemoryStream()){Wire.WriteFrame(stream,frame).GetAwaiter().GetResult();stream.Position=0;ProtocolAssert(frame.SequenceEqual(Wire.ReadFrame(stream).GetAwaiter().GetResult()),"frame_roundtrip");}n++;
   var key=Wire.Random(32);var client=Wire.Random(32);var host=Wire.Random(32);var sid=Wire.Random(16);long expiry=DateTime.UtcNow.AddSeconds(30).Ticks;var session=ProtocolSession(key,client,host,sid,expiry);var peer=ProtocolSession(key,client,host,sid,expiry);ProtocolAssert(Wire.FixedEquals(session.Proof("server-proof"),peer.Proof("server-proof")),"valid_mutual_proof");n++;
   ProtocolAssert(!Wire.FixedEquals(session.Proof("server-proof"),ProtocolSession(Wire.Random(32),client,host,sid,expiry).Proof("server-proof")),"wrong_secret");n++;
   ProtocolAssert(!Wire.FixedEquals(session.Proof("client-proof"),session.Proof("server-proof")),"proof_domain_separation");n++;
   byte[] changed=session.Proof("client-proof");changed[0]^=1;ProtocolAssert(!Wire.FixedEquals(changed,session.Proof("client-proof")),"tampered_client_proof");n++;
   changed=session.Proof("server-proof");changed[1]^=1;ProtocolAssert(!Wire.FixedEquals(changed,session.Proof("server-proof")),"tampered_server_proof");n++;
   ProtocolDeny(()=>ProtocolSession(key,client,host,sid,DateTime.UtcNow.AddSeconds(-1).Ticks).Check(),"expired_session");n++;
   var request=HeartbeatRequest();byte[] bytes=StrictJson.Bytes(request);session.AcceptRequest(bytes,session.Mac("request",bytes));n++;
   ProtocolDeny(()=>session.AcceptRequest(bytes,session.Mac("request",bytes)),"session_replay");n++;
   ProtocolDeny(()=>peer.AcceptRequest(Wire.Bytes("{}"),peer.Mac("request",bytes)),"tampered_raw_request");n++;
   ProtocolAssert(RequestContext.Parse(bytes).Operation=="heartbeat","valid_envelope");n++;
   request["extra"]="untrusted";ProtocolDeny(()=>RequestContext.Parse(StrictJson.Bytes(request)),"unknown_envelope_key");request.Remove("extra");n++;
   request["request_id"]="not-a-uuid";ProtocolDeny(()=>RequestContext.Parse(StrictJson.Bytes(request)),"invalid_uuid");request["request_id"]=Guid.NewGuid().ToString("D");n++;
   request["deadline_utc"]="no";ProtocolDeny(()=>RequestContext.Parse(StrictJson.Bytes(request)),"invalid_deadline");n++;
   request["deadline_utc"]=DateTime.UtcNow.AddSeconds(-1).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ");ProtocolDeny(()=>RequestContext.Parse(StrictJson.Bytes(request)).CheckDeadline(),"expired_first_seen");n++;
   ProtocolAssert(!Wire.Key(key,"session-auth").SequenceEqual(Wire.Key(key,"journal-auth")),"derived_key_separation");n++;
   // Real Windows pipe security and mutual authentication, no test provider Online claim.
   string sddl;uint flags;using(var server=UserSecurity.CreatePipe(out sddl,out flags)){ProtocolAssert((flags&8)==8&&sddl.Contains("D:P"),"live_pipe_descriptor_remote_flag");n++;
    File.WriteAllBytes(Path.Combine(EvidenceRoot,"pipe-security.json"),StrictJson.Bytes(Wire.Obj("sddl",sddl,"flags_hex",flags.ToString("x8"),"creation_pipe_mode_hex","00000008","max_instances",1,"elevated",false)));
    ProtocolDeny(()=>{string x;uint f;using(var second=UserSecurity.CreatePipe(out x,out f)){}},"single_active_pipe");n++;
    var worker=Task.Run(()=>{server.WaitForConnection();UserSecurity.VerifyPeer(server.SafePipeHandle,true);var accepted=HostProtocol.ServerAuth(server,key,Guid.NewGuid().ToString("D"));byte[] b=HostProtocol.ReceiveAuthenticated(server,accepted,"request");HostProtocol.SendAuthenticated(server,accepted,"response",b);});
    using(var pipe=new NamedPipeClientStream(".",Wire.PipeName,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)){pipe.Connect(1000);UserSecurity.PipeDescriptor(pipe.SafePipeHandle);UserSecurity.VerifyPeer(pipe.SafePipeHandle,false);var authenticated=HostProtocol.ClientAuth(pipe,key);HostProtocol.SendAuthenticated(pipe,authenticated,"request",bytes);ProtocolAssert(HostProtocol.ReceiveAuthenticated(pipe,authenticated,"response").SequenceEqual(bytes),"live_mutual_auth");}worker.GetAwaiter().GetResult();n++;
   }
   n+=RunMetadata();n+=RunAuthority();
   byte[] stdout=BridgeProgram.ResultBytes(Wire.Obj("unicode","тест😀","status","succeeded"));ProtocolAssert(stdout[stdout.Length-1]==10&&stdout[0]==123&&!stdout.Contains((byte)13),"stdout_utf8_no_bom_cr");byte[] json=stdout.Take(stdout.Length-1).ToArray();ProtocolAssert((string)StrictJson.Parse(json)["unicode"]=="тест😀","stdout_unicode_roundtrip");n+=2;
   var marker=Wire.Random(32);byte[] cipher=System.Security.Cryptography.ProtectedData.Protect(marker,Wire.Bytes("unit-test"),System.Security.Cryptography.DataProtectionScope.CurrentUser);ProtocolAssert(marker.SequenceEqual(System.Security.Cryptography.ProtectedData.Unprotect(cipher,Wire.Bytes("unit-test"),System.Security.Cryptography.DataProtectionScope.CurrentUser)),"dpapi_current_user_roundtrip");n++;
   if(!File.Exists(Path.Combine(UserSecurity.Root,"auth.dpapi"))){ProtocolDeny(()=>UserSecurity.Secret(false),"bridge_cannot_bootstrap_secret");ProtocolAssert(!File.Exists(Path.Combine(UserSecurity.Root,"auth.dpapi")),"missing_secret_remains_missing");n+=2;}
   return n;
  }
  static int RunAuthority(){int n=0;var body=HeartbeatRequest();body["deadline_utc"]=DateTime.UtcNow.AddSeconds(-5).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ");byte[] raw=StrictJson.Bytes(body);var context=RequestContext.Parse(raw);string path=Path.Combine(EvidenceRoot,"authority.journal");using(var journal=new Journal(path,Wire.Random(32))){journal.Record(context,"read","EXECUTING",Wire.Obj());journal.Record(context,"read","COMMITTED",Wire.Obj("status","succeeded","started_at",DateTime.UtcNow.ToString("o"),"finished_at",DateTime.UtcNow.ToString("o"),"execution_started",true));var session=ProtocolSession(Wire.Random(32),Wire.Random(32),Wire.Random(32),Wire.Random(16),DateTime.UtcNow.AddSeconds(30).Ticks);var prior=HostProgram.Execute(raw,session,journal,"private-test",8);ProtocolAssert((bool)((Dictionary<string,object>)prior["result"])["idempotent_replay"],"expired_committed_replay_current_authority");n++;
    foreach(var policy in new[]{new ControlAuthority(false,true,true),new ControlAuthority(true,false,true),new ControlAuthority(true,true,false)}){ProtocolDeny(()=>HostProgram.Execute(raw,session,journal,"private-test",8,policy),"revoked_authority_no_disclosure");n++;}
    body["idempotency_key"]=Guid.NewGuid().ToString("D");body["request_id"]=Guid.NewGuid().ToString("D");byte[] expired=StrictJson.Bytes(body);ProtocolDeny(()=>HostProgram.Execute(expired,session,journal,"private-test",8),"first_seen_expired_no_execution");n++;
   }
   foreach(string operation in new[]{"system_info","os_version","disk_summary","host_shutdown"}){
    var allowed=HeartbeatRequest();allowed["operation"]=operation;
    new ControlAuthority().Check(RequestContext.Parse(StrictJson.Bytes(allowed)));n++;
    allowed["arguments"]=Wire.Obj("extra",true);
    ProtocolDenyCode(()=>new ControlAuthority().Check(RequestContext.Parse(StrictJson.Bytes(allowed))),"ARGUMENT_SCHEMA","empty_extra_"+operation);n++;
   }
   foreach(string operation in new[]{"list_processes","services_query","startup_items_query","installed_apps_query"}){
    var allowed=HeartbeatRequest();allowed["operation"]=operation;allowed["arguments"]=Wire.Obj("offset",0,"limit",2);
    new ControlAuthority().Check(RequestContext.Parse(StrictJson.Bytes(allowed)));n++;
    foreach(var arguments in new[]{Wire.Obj(),Wire.Obj("offset",0),Wire.Obj("limit",2),Wire.Obj("offset",-1,"limit",2),Wire.Obj("offset",1000001,"limit",2),Wire.Obj("offset",0,"limit",0),Wire.Obj("offset",0,"limit",33),Wire.Obj("offset",0,"limit",2,"extra",true)}){
     allowed["arguments"]=arguments;
     ProtocolDenyCode(()=>new ControlAuthority().Check(RequestContext.Parse(StrictJson.Bytes(allowed))),"ARGUMENT_SCHEMA","paged_negative_"+operation);n++;
    }
   }
   foreach(string operation in new[]{"environment_summary","stat","list_directory","read_file","hash_file","write_file_atomic","process_info"}){
    var forbidden=HeartbeatRequest();forbidden["operation"]=operation;
    ProtocolDenyCode(()=>new ControlAuthority().Check(RequestContext.Parse(StrictJson.Bytes(forbidden))),"CAPABILITY_UNAVAILABLE","forbidden_"+operation);n++;
   }
   var shutdown=HeartbeatRequest();shutdown["operation"]="host_shutdown";byte[] shutdownRaw=StrictJson.Bytes(shutdown);
   using(var shutdownJournal=new Journal(Path.Combine(EvidenceRoot,"shutdown-authority.journal"),Wire.Random(32))){var shutdownSession=ProtocolSession(Wire.Random(32),Wire.Random(32),Wire.Random(32),Wire.Random(16),DateTime.UtcNow.AddSeconds(30).Ticks);var shutdownResponse=HostProgram.Execute(shutdownRaw,shutdownSession,shutdownJournal,"private-test",8);ProtocolAssert((string)shutdownResponse["status"]=="succeeded"&&(bool)((Dictionary<string,object>)shutdownResponse["result"])["shutting_down"]&&HostProgram.ShouldStopAfterResponse(shutdownRaw,shutdownResponse),"host_shutdown_success_response_and_stop_signal");n++;}
   var definitions=Capabilities.Definitions();
   string[] exact={"disk_summary","host_shutdown","installed_apps_query","list_processes","os_version","services_query","startup_items_query","system_info"};
   var implemented=definitions.Where(x=>(bool)x["implemented"]).Select(x=>(string)x["operation_id"]).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
   ProtocolAssert(Capabilities.B1.Length==7&&Capabilities.Control.Length==1&&definitions.Length==8&&definitions.All(x=>(bool)x["implemented"])&&implemented.SequenceEqual(exact)&&Capabilities.Implemented.OrderBy(x=>x,StringComparer.Ordinal).SequenceEqual(exact),"manifest_exact_eight_implemented");n++;
   foreach(var definition in definitions){
    string operation=(string)definition["operation_id"];bool paged=new[]{"list_processes","services_query","startup_items_query","installed_apps_query"}.Contains(operation);
    var argumentSchema=(Dictionary<string,object>)definition["argument_schema"];
    ProtocolAssert((string)argumentSchema["kind"]==(paged?"paged_v1":"empty_v1")&&!(bool)argumentSchema["additional_properties"]&&((IEnumerable<object>)argumentSchema["required"]).Cast<string>().SequenceEqual(paged?new[]{"offset","limit"}:new string[0]),"argument_schema_"+operation);n++;
    if(paged){ProtocolAssert(Convert.ToInt64(argumentSchema["offset_min"])==0&&Convert.ToInt64(argumentSchema["limit_min"])==1&&Convert.ToInt64(argumentSchema["limit_max"])==32,"paged_schema_bounds_"+operation);n++;}
    var effects=(Dictionary<string,object>)definition["effects"];
    ProtocolAssert((bool)effects["read"]==(operation!="host_shutdown")&&!(bool)effects["write"]&&!(bool)effects["network"]&&(bool)effects["process"]==(operation=="list_processes"||operation=="host_shutdown"),"manifest_effects_"+operation);n++;
    ProtocolAssert(Convert.ToInt64(definition["argument_schema_version"])==1&&Convert.ToInt64(definition["result_schema_version"])==1&&Convert.ToInt64(definition["max_input_bytes"])==512&&Convert.ToInt64(definition["max_output_bytes"])==32768&&Convert.ToInt64(definition["timeout_ms"])==10000&&!(bool)definition["cancellation_supported"]&&!(bool)definition["approval_required"],"manifest_limits_"+operation);n++;
    var resultSchema=(Dictionary<string,object>)definition["result_schema"];
    string expectedKind=operation=="list_processes"?"process_list_v1":operation=="services_query"?"service_list_v1":operation=="startup_items_query"?"startup_item_list_v1":operation=="installed_apps_query"?"installed_app_list_v1":operation+"_v1";
    ProtocolAssert((string)resultSchema["kind"]==expectedKind,"result_schema_kind_"+operation);n++;
    string[] required=operation=="system_info"?new[]{"architecture","logical_processors","page_size","physical_memory_bytes","available_physical_memory_bytes","memory_load_percent","computer_name"}:operation=="os_version"?new[]{"available","source","caption","version","build_number","os_architecture"}:operation=="disk_summary"?new[]{"items","truncated","next_offset"}:operation=="host_shutdown"?new[]{"shutting_down"}:new[]{"items","total_count","truncated","next_offset","partial","error_count"};
    ProtocolAssert(((IEnumerable<object>)resultSchema["required"]).Cast<string>().SequenceEqual(required),"result_schema_required_"+operation);n++;
   }
   ProtocolAssert(HostProtocol.SafeCode(new WindowsHostFault("token=private_marker"))=="INTERNAL_FAILURE","redacted_sensitive_fault");n++;return n;}
  static int RunMetadata(){int n=0;long expiry=DateTime.UtcNow.AddSeconds(30).Ticks;var valid=StrictJson.Parse(HandshakeMetadata.Create(Guid.NewGuid().ToString("D")));byte[] bytes=StrictJson.Bytes(valid);HandshakeMetadata.Validate(bytes,expiry);n++;
   var session=ProtocolSession(Wire.Random(32),Wire.Random(32),Wire.Random(32),Wire.Random(16),expiry);session.MetadataBytes=bytes;byte[] proof=session.Proof("server-proof");byte[] clientProof=session.Proof("client-proof");session.MetadataBytes=(byte[])bytes.Clone();session.MetadataBytes[1]^=1;ProtocolAssert(!Wire.FixedEquals(proof,session.Proof("server-proof")),"metadata_tampered_server_proof");ProtocolAssert(!Wire.FixedEquals(session.Proof("client-proof"),clientProof),"metadata_tampered_client_proof");n+=2;
   session.MetadataBytes=bytes;byte[] badHash=Wire.Digest(bytes);badHash[0]^=1;byte[] badProof=Wire.Hmac(session.Key,Wire.Tlv(Wire.Bytes("server-proof"),Wire.Bytes(Wire.Protocol),session.ClientNonce,session.HostNonce,session.SessionId,Wire.Bytes(session.Expiry.ToString(System.Globalization.CultureInfo.InvariantCulture)),Wire.Bytes(Wire.HostVersion),Wire.Bytes(Wire.PipeName),badHash,bytes));ProtocolAssert(!Wire.FixedEquals(proof,badProof),"metadata_hash_tamper");n++;
   ProtocolDeny(()=>Wire.DecodeBase64("%%%%",16384),"invalid_metadata_base64");ProtocolDeny(()=>Wire.DecodeBase64("e30= ",16384),"noncanonical_base64");ProtocolDeny(()=>HandshakeMetadata.Validate(new byte[16385],expiry),"metadata_oversize");ProtocolDeny(()=>HandshakeMetadata.Validate(new byte[]{123,34,0xc0,0xaf},expiry),"metadata_utf8");n+=4;
   ProtocolDeny(()=>HandshakeMetadata.Validate(Wire.Bytes("{\"metadata_version\":1,\"metadata_version\":1}"),expiry),"metadata_duplicate");valid["unexpected"]=true;ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"metadata_unknown_key");valid.Remove("unexpected");n+=2;
   object original=valid["issued_at_utc_ticks"];valid["issued_at_utc_ticks"]=DateTime.UtcNow.AddSeconds(-31).Ticks;ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"metadata_stale");valid["issued_at_utc_ticks"]=original;ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),(long)original-1),"metadata_after_expiry");n+=2;
   foreach(string key in new[]{"host_instance_id","principal_sid","host_binary_sha256"}){original=valid[key];valid[key]="invalid";ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"metadata_invalid_identity");valid[key]=original;n++;}
   original=valid["limitations"];valid["limitations"]=Enumerable.Repeat((object)"",33).ToArray();ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"metadata_limitations_limit");valid["limitations"]=original;n++;
   original=valid["granted_roots"];valid["granted_roots"]=Enumerable.Repeat((object)Wire.Obj("root_id","root","read",true,"write",false,"identity_sha256",new string('0',64)),33).ToArray();ProtocolDeny(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"metadata_root_limit");valid["granted_roots"]=original;n++;
   valid["implemented_capabilities"]=new object[]{"read_file"};ProtocolDenyCode(()=>HandshakeMetadata.Validate(StrictJson.Bytes(valid),expiry),"CAPABILITY_UNAVAILABLE","future_capability_not_offered");n++;
   return n;
  }
  public static Dictionary<string,object> HeartbeatRequest(){return Wire.Obj("protocol",Wire.Protocol,"request_id",Guid.NewGuid().ToString("D"),"idempotency_key",Guid.NewGuid().ToString("D"),"mission_id","checkpoint-a","task_id","heartbeat","attempt",1,"role","WINDOWS","grant_id","control","operation","heartbeat","deadline_utc",DateTime.UtcNow.AddSeconds(25).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ"),"arguments",Wire.Obj());}
 }
 public static class TestProgram {
  public static int Main(string[] args){if(args.Length!=1)return 2;try{string root=Path.GetFullPath(args[0]);UserSecurity.CheckLocalPath(root);Directory.CreateDirectory(root,UserSecurity.DirectoryAcl());HostTests.EvidenceRoot=root;int runtime=HostTests.RunRuntime();int privateFiles=HostTests.RunPrivateFiles();int protocol=HostTests.RunProtocol();int journal=HostTests.RunJournal(Path.Combine(root,"journal"));int path=HostTests.RunPaths(Path.Combine(root,"paths"));Console.WriteLine(Wire.Utf8.GetString(StrictJson.Bytes(Wire.Obj("status","WINDOWS_HOST_CHECKPOINT_A_TEST_PASS","runtime_tests",runtime,"private_file_tests",privateFiles,"protocol_tests",protocol,"journal_tests",journal,"path_tests",path,"total",runtime+privateFiles+protocol+journal+path))));return 0;}catch(Exception e){try{if(HostTests.EvidenceRoot!=null){object native=e.Data["win32_error"];File.WriteAllBytes(Path.Combine(HostTests.EvidenceRoot,"failure.json"),StrictJson.Bytes(Wire.Obj("status","BLOCKED","typed_fault",HostProtocol.SafeCode(e),"native_win32_error",native is int?native:null,"native_stage",e.Data["stage"] as string)));}}catch{}Console.Error.WriteLine(e is WindowsHostFault?e.Message:e.ToString());return 1;}}
 }
}
