using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
namespace Aao.WindowsHost {
 public sealed class WindowsHostFault:Exception { public string Code; public WindowsHostFault(string code):base(code){Code=code;} }
 public static class Wire {
  public const string Protocol="AAO-WINDOWS-HOST/1", PipeName="AI-Agent-Orchestrator.WindowsHost.v1", HostVersion="0.5.0";
  public const int MaxFrame=65536;
  public static readonly Encoding Utf8=new UTF8Encoding(false,true);
  public static byte[] Bytes(string s){return Utf8.GetBytes(s);}
  public static byte[] Random(int n){byte[] b=new byte[n];using(var r=RandomNumberGenerator.Create())r.GetBytes(b);return b;}
  public static byte[] Digest(byte[] b){using(var h=SHA256.Create())return h.ComputeHash(b);}
  public static string Hash(byte[] b){return BitConverter.ToString(Digest(b)).Replace("-","").ToLowerInvariant();}
  public static byte[] Hmac(byte[] k,byte[] b){using(var h=new HMACSHA256(k))return h.ComputeHash(b);}
  public static bool FixedEquals(byte[] a,byte[] b){if(a==null||b==null||a.Length!=32||b.Length!=32)return false;int d=0;for(int i=0;i<32;i++)d|=a[i]^b[i];return d==0;}
  public static byte[] Length(int n){return new byte[]{(byte)(n>>24),(byte)(n>>16),(byte)(n>>8),(byte)n};}
  public static int Size(byte[] b){uint n=((uint)b[0]<<24)|((uint)b[1]<<16)|((uint)b[2]<<8)|b[3];if(n==0||n>MaxFrame)throw new WindowsHostFault("FRAME_SIZE");return(int)n;}
  public static byte[] Tlv(params byte[][] fields){using(var m=new MemoryStream()){foreach(var f in fields){var n=Length(f.Length);m.Write(n,0,4);m.Write(f,0,f.Length);}return m.ToArray();}}
  public static byte[] Key(byte[] master,string domain){return Hmac(master,Tlv(Bytes("AAO-WH-KEY-V1"),Bytes(domain)));}
  static async Task<byte[]> Exact(Stream s,int n){byte[] b=new byte[n];int p=0;while(p<n){int k=await s.ReadAsync(b,p,n-p);if(k==0)throw new WindowsHostFault("DISCONNECTED");p+=k;}return b;}
  public static async Task<byte[]> ReadFrame(Stream s){byte[] n=await Exact(s,4);return await Exact(s,Size(n));}
  public static async Task WriteFrame(Stream s,byte[] b){if(b.Length==0||b.Length>MaxFrame)throw new WindowsHostFault("FRAME_SIZE");byte[] n=Length(b.Length);await s.WriteAsync(n,0,4);await s.WriteAsync(b,0,b.Length);await s.FlushAsync();}
  public static T Timed<T>(Task<T> task,int ms,IDisposable resource){if(!task.Wait(ms)){resource.Dispose();throw new WindowsHostFault("TIMED_OUT");}try{return task.GetAwaiter().GetResult();}catch(WindowsHostFault){throw;}catch{throw new WindowsHostFault("DISCONNECTED");}}
  public static void Timed(Task task,int ms,IDisposable resource){if(!task.Wait(ms)){resource.Dispose();throw new WindowsHostFault("TIMED_OUT");}try{task.GetAwaiter().GetResult();}catch(WindowsHostFault){throw;}catch{throw new WindowsHostFault("DISCONNECTED");}}
  public static Dictionary<string,object> Obj(params object[] kv){var d=new Dictionary<string,object>(StringComparer.Ordinal);for(int i=0;i<kv.Length;i+=2)d.Add((string)kv[i],kv[i+1]);return d;}
  public static string Text(Dictionary<string,object>d,string k,int max){object v;if(!d.TryGetValue(k,out v)||!(v is string)||((string)v).Length==0||((string)v).Length>max)throw new WindowsHostFault("ARGUMENT_SCHEMA");return(string)v;}
  public static long Integer(Dictionary<string,object>d,string k){object v;if(!d.TryGetValue(k,out v)||!(v is long))throw new WindowsHostFault("ARGUMENT_SCHEMA");return(long)v;}
  public static void Keys(Dictionary<string,object>d,params string[] keys){if(d.Count!=keys.Length||keys.Any(k=>!d.ContainsKey(k)))throw new WindowsHostFault("ARGUMENT_SCHEMA");}
  public static byte[] DecodeBase64(string value,int max){try{if(value.Length>((max+2)/3)*4)throw new Exception();byte[] b=Convert.FromBase64String(value);if(b.Length>max||Convert.ToBase64String(b)!=value)throw new Exception();return b;}catch{throw new WindowsHostFault("AUTH_INVALID");}}
  public static byte[] Base64(Dictionary<string,object>d,string k,int length){try{var b=DecodeBase64(Text(d,k,((length+2)/3)*4),length);if(b.Length!=length)throw new Exception();return b;}catch{throw new WindowsHostFault("AUTH_INVALID");}}
 }
 // Bounded hand parser avoids permissive serializer semantics (duplicates, floats, bad surrogates).
 public sealed class StrictJson {
  string text;int pos;StrictJson(string s){text=s;}
  public static Dictionary<string,object> Parse(byte[] b){if(b.Length==0||b.Length>Wire.MaxFrame)throw new WindowsHostFault("JSON_SIZE");try{var p=new StrictJson(Wire.Utf8.GetString(b));object v=p.Value(0);p.Space();if(p.pos!=p.text.Length||!(v is Dictionary<string,object>))throw new WindowsHostFault("JSON_INVALID");return(Dictionary<string,object>)v;}catch(WindowsHostFault){throw;}catch{throw new WindowsHostFault("JSON_INVALID");}}
  void Space(){while(pos<text.Length&&" \t\r\n".IndexOf(text[pos])>=0)pos++;}
  char Peek(){Space();if(pos>=text.Length)throw new WindowsHostFault("JSON_INVALID");return text[pos];}
  bool Eat(char c){Space();if(pos<text.Length&&text[pos]==c){pos++;return true;}return false;}
  void Require(char c){if(!Eat(c))throw new WindowsHostFault("JSON_INVALID");}
  object Value(int depth){if(depth>16)throw new WindowsHostFault("JSON_DEPTH");char c=Peek();if(c=='{'){pos++;var d=new Dictionary<string,object>(StringComparer.Ordinal);if(Eat('}'))return d;do{if(d.Count>=128)throw new WindowsHostFault("JSON_ITEMS");string k=String();Require(':');if(d.ContainsKey(k))throw new WindowsHostFault("JSON_DUPLICATE");d.Add(k,Value(depth+1));}while(Eat(','));Require('}');return d;}
   if(c=='['){pos++;var a=new List<object>();if(Eat(']'))return a;do{if(a.Count>=256)throw new WindowsHostFault("JSON_ITEMS");a.Add(Value(depth+1));}while(Eat(','));Require(']');return a;}
   if(c=='"')return String();foreach(string literal in new[]{"true","false","null"})if(pos+literal.Length<=text.Length&&text.Substring(pos,literal.Length)==literal){pos+=literal.Length;return literal=="null"?null:(object)(literal=="true");}
   int start=pos;if(c=='-')pos++;if(pos>=text.Length||text[pos]<'0'||text[pos]>'9')throw new WindowsHostFault("JSON_NUMBER");if(text[pos]=='0')pos++;else while(pos<text.Length&&text[pos]>='0'&&text[pos]<='9')pos++;long n;if(!long.TryParse(text.Substring(start,pos-start),System.Globalization.NumberStyles.AllowLeadingSign,System.Globalization.CultureInfo.InvariantCulture,out n))throw new WindowsHostFault("JSON_NUMBER");return n;
  }
  char Hex(){if(pos+4>text.Length)throw new WindowsHostFault("JSON_STRING");int n;string s=text.Substring(pos,4);if(!int.TryParse(s,System.Globalization.NumberStyles.AllowHexSpecifier,System.Globalization.CultureInfo.InvariantCulture,out n))throw new WindowsHostFault("JSON_STRING");pos+=4;return(char)n;}
  string String(){Require('"');var b=new StringBuilder();bool ended=false;while(pos<text.Length){char c=text[pos++];if(c=='"'){ended=true;break;}if(c<32)throw new WindowsHostFault("JSON_STRING");if(c=='\\'){if(pos>=text.Length)throw new WindowsHostFault("JSON_STRING");char e=text[pos++];switch(e){case '"':c='"';break;case '\\':c='\\';break;case '/':c='/';break;case 'b':c='\b';break;case 'f':c='\f';break;case 'n':c='\n';break;case 'r':c='\r';break;case 't':c='\t';break;case 'u':c=Hex();break;default:throw new WindowsHostFault("JSON_STRING");}}
    b.Append(c);if(b.Length>32768)throw new WindowsHostFault("JSON_STRING_SIZE");}if(!ended)throw new WindowsHostFault("JSON_STRING");string result=b.ToString();for(int i=0;i<result.Length;i++){if(char.IsHighSurrogate(result[i])){if(++i>=result.Length||!char.IsLowSurrogate(result[i]))throw new WindowsHostFault("JSON_SURROGATE");}else if(char.IsLowSurrogate(result[i]))throw new WindowsHostFault("JSON_SURROGATE");}return result;}
  static void Write(StringBuilder b,object o,int depth){if(depth>16)throw new WindowsHostFault("JSON_DEPTH");if(o==null){b.Append("null");return;}if(o is string){b.Append('"');foreach(char c in(string)o){if(c=='"'||c=='\\'){b.Append('\\');b.Append(c);}else if(c<32)b.Append("\\u"+((int)c).ToString("x4"));else b.Append(c);}b.Append('"');return;}if(o is bool){b.Append((bool)o?"true":"false");return;}if(o is long||o is int){b.Append(Convert.ToString(o,System.Globalization.CultureInfo.InvariantCulture));return;}
   var d=o as IDictionary<string,object>;if(d!=null){b.Append('{');bool comma=false;foreach(string k in d.Keys.OrderBy(x=>x,StringComparer.Ordinal)){if(comma)b.Append(',');comma=true;Write(b,k,depth+1);b.Append(':');Write(b,d[k],depth+1);}b.Append('}');return;}
   var a=o as System.Collections.IEnumerable;if(a!=null){b.Append('[');bool comma=false;foreach(object v in a){if(comma)b.Append(',');comma=true;Write(b,v,depth+1);}b.Append(']');return;}throw new WindowsHostFault("JSON_TYPE");}
  public static byte[] Bytes(object o){var b=new StringBuilder();Write(b,o,0);var raw=Wire.Bytes(b.ToString());if(raw.Length>Wire.MaxFrame)throw new WindowsHostFault("JSON_SIZE");return raw;}
 }
 public sealed class RequestContext {
  public string RequestId,IdempotencyKey,RequestHash,Operation,Role,GrantId,MissionId,TaskId;public long Attempt;public DateTime Deadline;public Dictionary<string,object> Arguments;
  public static RequestContext Parse(byte[] raw){var d=StrictJson.Parse(raw);Wire.Keys(d,"protocol","request_id","idempotency_key","mission_id","task_id","attempt","role","grant_id","operation","deadline_utc","arguments");if(Wire.Text(d,"protocol",64)!=Wire.Protocol)throw new WindowsHostFault("PROTOCOL");var r=new RequestContext();r.RequestId=Uuid(d,"request_id");r.IdempotencyKey=Uuid(d,"idempotency_key");r.MissionId=Wire.Text(d,"mission_id",128);r.TaskId=Wire.Text(d,"task_id",128);r.Attempt=Wire.Integer(d,"attempt");if(r.Attempt<1||r.Attempt>1000)throw new WindowsHostFault("ARGUMENT_SCHEMA");r.Role=Wire.Text(d,"role",32);r.GrantId=Wire.Text(d,"grant_id",128);r.Operation=Wire.Text(d,"operation",64);if(!DateTime.TryParseExact(Wire.Text(d,"deadline_utc",32),"yyyy-MM-ddTHH:mm:ss.fffffffZ",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.AssumeUniversal|System.Globalization.DateTimeStyles.AdjustToUniversal,out r.Deadline))throw new WindowsHostFault("DEADLINE_INVALID");r.Arguments=d["arguments"] as Dictionary<string,object>;if(r.Arguments==null)throw new WindowsHostFault("ARGUMENT_SCHEMA");r.RequestHash=Wire.Hash(raw);return r;}
  static string Uuid(Dictionary<string,object>d,string k){string s=Wire.Text(d,k,36);Guid id;if(!Guid.TryParseExact(s,"D",out id)||id.ToString("D")!=s)throw new WindowsHostFault("UUID_INVALID");return s;}
  public void CheckDeadline(){if(Deadline<=DateTime.UtcNow||Deadline>DateTime.UtcNow.AddSeconds(30))throw new WindowsHostFault("DEADLINE_EXPIRED");}
 }
 public sealed class SessionAuth {
  public byte[] ClientNonce,HostNonce,SessionId,Key,MetadataBytes;public long Expiry;bool used;
  public SessionAuth(byte[] auth,byte[] client,byte[] host,byte[] sid,long expiry){if(client.Length!=32||host.Length!=32||sid.Length!=16)throw new WindowsHostFault("AUTH_INVALID");ClientNonce=client;HostNonce=host;SessionId=sid;Expiry=expiry;Key=Wire.Hmac(auth,Wire.Tlv(Wire.Bytes("AAO-WH-KDF-V1"),Wire.Bytes(Wire.Protocol),client,host,sid,Wire.Bytes(expiry.ToString(System.Globalization.CultureInfo.InvariantCulture))));}
  public byte[] Proof(string domain){if(MetadataBytes==null)throw new WindowsHostFault("AUTH_METADATA");return Wire.Hmac(Key,Wire.Tlv(Wire.Bytes(domain),Wire.Bytes(Wire.Protocol),ClientNonce,HostNonce,SessionId,Wire.Bytes(Expiry.ToString(System.Globalization.CultureInfo.InvariantCulture)),Wire.Bytes(Wire.HostVersion),Wire.Bytes(Wire.PipeName),Wire.Digest(MetadataBytes),MetadataBytes));}
  public void Check(){long now=DateTime.UtcNow.Ticks;if(now>=Expiry||Expiry>now+TimeSpan.FromSeconds(31).Ticks)throw new WindowsHostFault("SESSION_EXPIRED");}
  public byte[] Mac(string domain,byte[] raw){return Wire.Hmac(Key,Wire.Tlv(Wire.Bytes(domain),Wire.Bytes(Wire.Protocol),SessionId,Wire.Bytes("1"),Wire.Digest(raw),raw));}
  public void AcceptRequest(byte[] raw,byte[] mac){Check();if(used)throw new WindowsHostFault("REPLAY");if(!Wire.FixedEquals(Mac("request",raw),mac))throw new WindowsHostFault("AUTH_INVALID");used=true;}
 }
}
