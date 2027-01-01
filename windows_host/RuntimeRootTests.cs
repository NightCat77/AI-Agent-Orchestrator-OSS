using System;
using System.IO;
using System.Linq;
namespace Aao.WindowsHost {
 public static partial class HostTests {
  static void RuntimeExpect(Action action,string code){try{action();}catch(WindowsHostFault f){ProtocolAssert(f.Code==code,"runtime_expected_"+code+"_received_"+f.Code);return;}throw new Exception("TEST_FAILED:runtime_missing_"+code);}
  public static int RunRuntime(){int count=0;byte[] id=Enumerable.Repeat((byte)1,16).ToArray();
   string logical="C:\\Users\\Fixture\\AppData\\Local";
   ProtocolAssert(!RuntimeRootRules.Check(logical,logical,false,1,1,id,0x10),"runtime_exact_nonvirtualized");count++;
   ProtocolAssert(RuntimeRootRules.Check(logical+"\\AI-Agent-Orchestrator",logical+"\\Packages\\Fixture\\LocalCache\\Local\\AI-Agent-Orchestrator",true,1,1,id,0x10),"runtime_one_trusted_alias");count++;
   RuntimeExpect(()=>RuntimeRootRules.Check(logical,logical+"\\Alias",false,1,1,id,0x10),"RUNTIME_ROOT_ALIAS_UNEXPECTED");count++;
   RuntimeExpect(()=>RuntimeRootRules.Check(logical,logical,true,1,1,id,0x410),"RUNTIME_REPARSE");count++;
   foreach(string bad in new[]{"\\\\server\\share","\\\\?\\C:\\device","\\\\.\\NUL"}){RuntimeExpect(()=>RuntimeRootRules.Check(logical,bad,true,1,1,id,0x10),"RUNTIME_ROOT_LOCAL_REQUIRED");count++;}
   RuntimeExpect(()=>RuntimeRootRules.Check(logical,logical,true,1,2,id,0x10),"RUNTIME_ROOT_IDENTITY");count++;
   RuntimeExpect(()=>RuntimeRootRules.Check(logical,logical,true,1,1,new byte[16],0x10),"RUNTIME_ROOT_IDENTITY");count++;
   RuntimeExpect(()=>RuntimeRootRules.Match(new string('a',64),new string('b',64)),"RUNTIME_ROOT_IDENTITY_MISMATCH");count++;
   var first=UserSecurity.Runtime;using(var second=TrustedRuntimeRoot.Open()){
    RuntimeRootRules.Match(first.IdentityHash,second.IdentityHash);
    ProtocolAssert(first.Volume==second.Volume&&first.FileId==second.FileId&&first.PhysicalRuntimeRoot==second.PhysicalRuntimeRoot,"runtime_two_independent_native_pins_match");count++;
   }
   ProtocolAssert(UserSecurity.LogicalRoot==Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AI-Agent-Orchestrator","WindowsHost"),"runtime_fixed_logical_root");count++;
   ProtocolAssert(typeof(TrustedRuntimeRoot).GetConstructors().Length==0&&typeof(TrustedRuntimeRoot).GetMethods().All(m=>m.Name!="Open"),"bootstrap_not_public_operation_mode");count++;
   foreach(string leaf in new[]{"auth.dpapi","journal.v1","host-instance.txt","local-policy.json"}){ProtocolAssert(UserSecurity.StatePath(leaf)==Path.Combine(first.PhysicalRuntimeRoot,leaf),"runtime_state_uses_pinned_physical");count++;}
   RuntimeExpect(()=>UserSecurity.StatePath("..\\outside"),"RUNTIME_STATE_NAME");count++;
   byte[] request=StrictJson.Bytes(HeartbeatRequest());var parsed=StrictJson.Parse(request);parsed["runtime_root"]="C:\\different";ProtocolDeny(()=>RequestContext.Parse(StrictJson.Bytes(parsed)),"request_cannot_override_runtime");count++;
   File.WriteAllBytes(Path.Combine(EvidenceRoot,"runtime-bootstrap.json"),StrictJson.Bytes(first.PrivateEvidence()));
   return count;
  }
 }
}
