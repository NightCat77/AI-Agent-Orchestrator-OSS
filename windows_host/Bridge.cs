using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading.Tasks;
namespace Aao.WindowsHost {
 public static class BridgeProgram {
  internal static byte[] ResultBytes(Dictionary<string,object> result){byte[] raw=StrictJson.Bytes(result);byte[] bytes=new byte[raw.Length+1];Buffer.BlockCopy(raw,0,bytes,0,raw.Length);bytes[raw.Length]=10;return bytes;}
  static void Output(Dictionary<string,object> result){byte[] raw=ResultBytes(result);using(var output=Console.OpenStandardOutput()){output.Write(raw,0,raw.Length);output.Flush();}}
  public static int Main(string[] args){if(args.Length!=0){Output(HostProtocol.Error("ARGUMENT_SCHEMA"));return 2;}try{var work=Task.Run(()=>Run());if(!work.Wait(35000)){Output(HostProtocol.Error("TIMED_OUT"));return 3;}var response=work.GetAwaiter().GetResult();Output(response);return(response.ContainsKey("status")&&(string)response["status"]=="succeeded")?0:2;}catch(Exception e){var aggregate=e as AggregateException;if(aggregate!=null&&aggregate.InnerExceptions.Count==1)e=aggregate.InnerExceptions[0];Output(HostProtocol.Error(HostProtocol.SafeCode(e)));return 2;}}
  static Dictionary<string,object> Run(){UserSecurity.EnsureRuntime();using(var input=Console.OpenStandardInput()){var memory=new MemoryStream();byte[] buffer=new byte[4096];int n;while((n=input.Read(buffer,0,buffer.Length))>0){if(memory.Length+n>Wire.MaxFrame)throw new WindowsHostFault("FRAME_SIZE");memory.Write(buffer,0,n);}byte[] raw=memory.ToArray();var request=RequestContext.Parse(raw);byte[] master=UserSecurity.Secret(false);byte[] auth=Wire.Key(master,"session-auth");Array.Clear(master,0,master.Length);using(var pipe=new NamedPipeClientStream(".",Wire.PipeName,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)){pipe.Connect(3000);UserSecurity.PipeDescriptor(pipe.SafePipeHandle);UserSecurity.VerifyPeer(pipe.SafePipeHandle,false);var session=HostProtocol.ClientAuth(pipe,auth);HostProtocol.SendAuthenticated(pipe,session,"request",raw);byte[] resultRaw=HostProtocol.ReceiveAuthenticated(pipe,session,"response");var result=StrictJson.Parse(resultRaw);if(Wire.Text(result,"protocol",64)!=Wire.Protocol||Wire.Text(result,"session_id",32)!=Convert.ToBase64String(session.SessionId)||Wire.Text(result,"request_id",36)!=request.RequestId)throw new WindowsHostFault("RESULT_ID_MISMATCH");return result;}}}
 }
}
