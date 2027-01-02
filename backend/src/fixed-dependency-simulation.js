import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerDynamicNativeStaticToolchain} from './dynamic-native-static.js';
import {registerCSharpIntervalToolchain} from './csharp-interval-analysis.js';
import {createServer} from 'node:http';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,realpath,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {registerFixedNodeArtifact,emitFixedNodeArtifact} from './fixed-node-runtime-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const fixtures={
 success:{status:200,body:'{"version":"fixture-v1","value":7}',expected:'ACCEPTED'},
 malformed:{status:200,body:'{',expected:'INVALID_JSON'},
 wrongType:{status:200,body:'{"version":"fixture-v1","value":"bad"}',expected:'INVALID_SCHEMA'},
 stale:{status:200,body:'{"version":"fixture-v0","value":7}',expected:'STALE_REVISION'},
 unavailable:{status:503,body:'{}',expected:'UPSTREAM_UNAVAILABLE'},
 redirect:{status:302,body:'',expected:'REDIRECT_REFUSED'},
 oversize:{status:200,body:'x'.repeat(2048),expected:'BODY_LIMIT'},
 timeout:{status:200,body:'',expected:'TIMEOUT'},
};
const nodeSource=`
const port=Number(process.argv[2]);let result;
try{
 const r=await fetch('http://127.0.0.1:'+port+'/fixture',{redirect:'manual',signal:AbortSignal.timeout(1300)});
 if(r.status>=300&&r.status<400) result='REDIRECT_REFUSED';
 else if(r.status!==200)result='UPSTREAM_UNAVAILABLE';
 else {const bytes=await r.arrayBuffer();if(bytes.byteLength>1024)result='BODY_LIMIT';else{
  let x;try{x=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{result='INVALID_JSON';}
  if(!result)result=!x||typeof x!=='object'||Array.isArray(x)||Object.keys(x).sort().join(',')!=='value,version'||typeof x.version!=='string'||!Number.isSafeInteger(x.value)?'INVALID_SCHEMA':x.version!=='fixture-v1'?'STALE_REVISION':'ACCEPTED';
 }}
}catch(e){result=['TimeoutError','AbortError'].includes(e.name)?'TIMEOUT':'TRANSPORT_ERROR';}
console.log(result);
`;
const tsSource=`interface Number {}
interface Object {}
declare const Number: (value:string)=>number;
declare const process: {argv:{[index:number]:string}};
declare const console: {log(message:string):void};
declare const JSON: {parse(value:string):unknown};
declare const Object: {keys(value:object): {length:number;[index:number]:string}};
declare const Array: {isArray(value:unknown):boolean};
interface Array<T> {length:number;[index:number]:T}
declare const Buffer: {concat(chunks:Chunk[]):Chunk};
interface Chunk {length:number;toString(encoding:'utf8'):string}
interface Response {
 statusCode?:number;
 on(event:'data',cb:(chunk:Chunk)=>void):void;
 on(event:'end',cb:()=>void):void;
 on(event:'error',cb:()=>void):void;
 destroy():void;resume():void;
}
interface Request {setTimeout(ms:number,callback:()=>void):void; on(event:'error',cb:()=>void):void;destroy():void}
declare const require: (module:'node:http')=>{get(options:{hostname:string;port:number;path:string;agent:false},cb:(response:Response)=>void):Request};
const http=require('node:http'),port=Number(process.argv[2]);
let complete=false;
function finish(value:string):void {if(!complete){complete=true;console.log(value);}}
const request=http.get({hostname:'127.0.0.1',port,path:'/fixture',agent:false},(response)=>{
 const status=response.statusCode;
 if(status===undefined){finish('TRANSPORT_ERROR');response.resume();return;}
 if(status>=300&&status<400){finish('REDIRECT_REFUSED');response.resume();return;}
 if(status!==200){finish('UPSTREAM_UNAVAILABLE');response.resume();return;}
 let bytes=0;const chunks:Chunk[]=[];
 response.on('data',chunk=>{
  bytes+=chunk.length;
  if(bytes>1024){finish('BODY_LIMIT');response.destroy();return;}
  chunks[chunks.length]=chunk;
 });
 response.on('error',()=>finish('TRANSPORT_ERROR'));
 response.on('end',()=>{
  if(complete)return;
  let data:unknown;
  try{data=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{finish('INVALID_JSON');return;}
  if(data===null||typeof data!=='object'||Array.isArray(data)){finish('INVALID_SCHEMA');return;}
  const value=data as {version?:unknown;value?:unknown},keys=Object.keys(data);
  if(keys.length!==2||!((keys[0]==='version'&&keys[1]==='value')||(keys[0]==='value'&&keys[1]==='version'))||typeof value.version!=='string'||typeof value.value!=='number'||!isInteger(value.value)){finish('INVALID_SCHEMA');return;}
  finish(value.version==='fixture-v1'?'ACCEPTED':'STALE_REVISION');
 });
});
function isInteger(n:number):boolean{return n%1===0&&n<=9007199254740991&&n>=-9007199254740991;}
request.setTimeout(1300,()=>{finish('TIMEOUT');request.destroy();});
request.on('error',()=>finish('TRANSPORT_ERROR'));
`;
const pythonSource=`
import http.client,json,socket,sys
port=int(sys.argv[1]); connection=http.client.HTTPConnection("127.0.0.1",port,timeout=1.3)
try:
 connection.request("GET","/fixture"); r=connection.getresponse()
 if 300<=r.status<400: result="REDIRECT_REFUSED"
 elif r.status!=200: result="UPSTREAM_UNAVAILABLE"
 else:
  data=r.read(1025)
  if len(data)>1024: result="BODY_LIMIT"
  else:
   try: x=json.loads(data.decode("utf-8"))
   except (ValueError,UnicodeError): result="INVALID_JSON"
   else:
    if not isinstance(x,dict) or set(x)!=set(("version","value")) or type(x["version"]) is not str or type(x["value"]) is not int: result="INVALID_SCHEMA"
    elif x["version"]!="fixture-v1": result="STALE_REVISION"
    else: result="ACCEPTED"
except (socket.timeout,TimeoutError): result="TIMEOUT"
except OSError: result="TRANSPORT_ERROR"
finally: connection.close()
print(result)
`;
const javaSource=`import java.net.*;
import java.net.http.*;
import java.time.*;
import java.nio.charset.*;
import java.util.regex.*;
public final class Fixture {
 public static void main(String[] args) throws Exception {
  String result;
  try {
   var client=HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).proxy(ProxySelector.of(null)).connectTimeout(Duration.ofMillis(1300)).build();
   var request=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+Integer.parseInt(args[0])+"/fixture")).timeout(Duration.ofMillis(1300)).GET().build();
   var response=client.send(request,HttpResponse.BodyHandlers.ofInputStream());
   try(var body=response.body()){
    int code=response.statusCode();
    if(code>=300&&code<400)result="REDIRECT_REFUSED";
    else if(code!=200)result="UPSTREAM_UNAVAILABLE";
    else{
     byte[] data=body.readNBytes(1025);
     if(data.length>1024)result="BODY_LIMIT";
     else {
      String s=new String(data,StandardCharsets.UTF_8);
      // Only the registered synthetic JSON response grammar, not a general JSON parser.
      Matcher m=Pattern.compile("^\\\\{\\"version\\":\\"([A-Za-z0-9-]+)\\",\\"value\\":(-?[0-9]+|\\"[A-Za-z]+\\")\\\\}$").matcher(s);
      if(!m.matches())result="INVALID_JSON";
      else if(m.group(2).startsWith("\\""))result="INVALID_SCHEMA";
      else if(!m.group(1).equals("fixture-v1"))result="STALE_REVISION";
      else result="ACCEPTED";
     }
    }
   }
  }catch(HttpTimeoutException e){result="TIMEOUT";}catch(java.io.IOException e){result="TRANSPORT_ERROR";}
  System.out.println(result);
 }
}
`;
const goSource=`package main
import ("encoding/json";"fmt";"net/http";"io";"os";"time";"errors";"context")
func main(){
 client:=&http.Client{Timeout:1300*time.Millisecond,Transport:&http.Transport{Proxy:nil},CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 defer client.CloseIdleConnections()
 r,e:=client.Get("http://127.0.0.1:"+os.Args[1]+"/fixture")
 if e!=nil {if errors.Is(e,context.DeadlineExceeded){fmt.Println("TIMEOUT")}else{fmt.Println("TRANSPORT_ERROR")};return}
 defer r.Body.Close()
 if r.StatusCode>=300&&r.StatusCode<400{fmt.Println("REDIRECT_REFUSED");return}
 if r.StatusCode!=200{fmt.Println("UPSTREAM_UNAVAILABLE");return}
 b,e:=io.ReadAll(io.LimitReader(r.Body,1025));if e!=nil{fmt.Println("TRANSPORT_ERROR");return};if len(b)>1024{fmt.Println("BODY_LIMIT");return}
 var m map[string]json.RawMessage
 if json.Unmarshal(b,&m)!=nil{fmt.Println("INVALID_JSON");return}
 var version string;var value int
 if len(m)!=2||json.Unmarshal(m["version"],&version)!=nil||json.Unmarshal(m["value"],&value)!=nil{fmt.Println("INVALID_SCHEMA");return}
 if version!="fixture-v1"{fmt.Println("STALE_REVISION");return};fmt.Println("ACCEPTED")
}
`;
const csharpSource=`
using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
static class Fixture {
 static async Task Main(string[] args) {
  string result;
  using var handler=new HttpClientHandler {AllowAutoRedirect=false,UseProxy=false};
  using var client=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
  using var timeout=new CancellationTokenSource(1300);
  try {
   using var response=await client.GetAsync("http://127.0.0.1:"+int.Parse(args[0])+"/fixture",HttpCompletionOption.ResponseHeadersRead,timeout.Token);
   int code=(int)response.StatusCode;
   if(code>=300&&code<400)result="REDIRECT_REFUSED";
   else if(code!=200)result="UPSTREAM_UNAVAILABLE";
   else {
    using var stream=await response.Content.ReadAsStreamAsync(timeout.Token);
    byte[] data=new byte[1025];int n=0;
    while(n<data.Length){int count=await stream.ReadAsync(data.AsMemory(n),timeout.Token);if(count==0)break;n+=count;}
    if(n>1024)result="BODY_LIMIT";
    else{
     try{
      using var doc=JsonDocument.Parse(data.AsMemory(0,n));var x=doc.RootElement;
      if(x.ValueKind!=JsonValueKind.Object||x.EnumerateObject().Count()!=2||!x.TryGetProperty("version",out var version)||version.ValueKind!=JsonValueKind.String||!x.TryGetProperty("value",out var value)||value.ValueKind!=JsonValueKind.Number||!value.TryGetInt64(out long v)||v < -9007199254740991L||v > 9007199254740991L)result="INVALID_SCHEMA";
      else if(version.GetString()!="fixture-v1")result="STALE_REVISION";else result="ACCEPTED";
     }catch(JsonException){result="INVALID_JSON";}
    }
   }
  }catch(OperationCanceledException){result="TIMEOUT";}catch(HttpRequestException){result="TRANSPORT_ERROR";}catch(IOException){result="TRANSPORT_ERROR";}
  Console.WriteLine(result);
 }
}
`;
const csharpRuntime=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:'8.0.15'},rollForward:'Disable'}});
const dotnetEnvironment=(binary,cwd)=>['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache')];
const phpSource=`<?php
declare(strict_types=1);
function result(string $r): never {echo $r,"\\n";exit(0);}
function remaining($s,int $deadline): void { $left=$deadline-hrtime(true);if($left<=0)result("TIMEOUT");stream_set_timeout($s,intdiv($left,1000000000),intdiv($left%1000000000,1000));}
if($argc!==2||!preg_match('/^[0-9]+$/D',$argv[1]))exit(2);
$port=(int)$argv[1];if($port<1||$port>65535)exit(2);
$deadline=hrtime(true)+1300000000;
$s=@stream_socket_client("tcp://127.0.0.1:".$port,$errno,$errstr,1.3,STREAM_CLIENT_CONNECT);if($s===false)result("TRANSPORT_ERROR");
$request="GET /fixture HTTP/1.0\\r\\nHost: 127.0.0.1:".$port."\\r\\nConnection: close\\r\\n\\r\\n";
remaining($s,$deadline);if(fwrite($s,$request)!==strlen($request))result("TRANSPORT_ERROR");
remaining($s,$deadline);$line=fgets($s,1025);
if($line===false)result(stream_get_meta_data($s)["timed_out"]?"TIMEOUT":"TRANSPORT_ERROR");
if(!preg_match('/^HTTP\\/1\\.[01] ([0-9]{3}) [^\\r\\n]*\\r\\n$/D',$line,$m))result("TRANSPORT_ERROR");$status=(int)$m[1];$headers=strlen($line);
while(true){remaining($s,$deadline);$line=fgets($s,1025);if($line===false)result(stream_get_meta_data($s)["timed_out"]?"TIMEOUT":"TRANSPORT_ERROR");$headers+=strlen($line);if($headers>4096||!str_ends_with($line,"\\r\\n"))result("TRANSPORT_ERROR");if($line==="\\r\\n")break;if(str_starts_with(strtolower($line),"transfer-encoding:"))result("TRANSPORT_ERROR");}
if($status>=300&&$status<400)result("REDIRECT_REFUSED");if($status!==200)result("UPSTREAM_UNAVAILABLE");
$body="";while(!feof($s)&&strlen($body)<1025){remaining($s,$deadline);$b=fread($s,1025-strlen($body));if($b===false||stream_get_meta_data($s)["timed_out"])result(stream_get_meta_data($s)["timed_out"]?"TIMEOUT":"TRANSPORT_ERROR");$body.=$b;}
fclose($s);if(strlen($body)>1024)result("BODY_LIMIT");
try{$x=json_decode($body,false,512,JSON_THROW_ON_ERROR);}catch(JsonException $e){result("INVALID_JSON");}
if(!is_object($x)||count(get_object_vars($x))!==2||!isset($x->version,$x->value)||!is_string($x->version)||!is_int($x->value)||abs($x->value)>9007199254740991)result("INVALID_SCHEMA");
result($x->version==="fixture-v1"?"ACCEPTED":"STALE_REVISION");
`;
const nativeSocketSource=`#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int emit(int fd,const char *status){if(fd>=0)close(fd);puts(status);return 0;}
int main(int argc,char **argv){
 if(argc!=2)return 2;
 char *end=NULL;long port=strtol(argv[1],&end,10);if(!end||*end||port<1||port>65535)return 2;
 int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return emit(-1,"TRANSPORT_ERROR");
 struct timeval deadline;deadline.tv_sec=1;deadline.tv_usec=300000;
 if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&deadline,sizeof(deadline))||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&deadline,sizeof(deadline)))return emit(fd,"TRANSPORT_ERROR");
 struct sockaddr_in addr;memset(&addr,0,sizeof(addr));addr.sin_family=AF_INET;addr.sin_port=htons((unsigned short)port);addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 if(connect(fd,(const struct sockaddr *)&addr,sizeof(addr)))return emit(fd,"TRANSPORT_ERROR");
 const char req[]="GET /fixture HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n";
 size_t sent=0;while(sent<sizeof(req)-1){ssize_t n=send(fd,req+sent,sizeof(req)-1-sent,0);if(n<=0)return emit(fd,"TRANSPORT_ERROR");sent+=(size_t)n;}
 char buffer[4097];size_t len=0;
 for(;;){
  if(len==sizeof(buffer)-1)return emit(fd,"BODY_LIMIT");
  ssize_t n=recv(fd,buffer+len,sizeof(buffer)-1-len,0);
  if(n<0)return emit(fd,(errno==EAGAIN||errno==EWOULDBLOCK||errno==ETIMEDOUT)?"TIMEOUT":"TRANSPORT_ERROR");
  if(n==0)break;
  len+=(size_t)n;
 }
 buffer[len]=0;
 char *body=strstr(buffer,"\\r\\n\\r\\n");if(!body)return emit(fd,"TRANSPORT_ERROR");
 int code=0;if(sscanf(buffer,"HTTP/1.1 %d",&code)!=1)return emit(fd,"TRANSPORT_ERROR");
 if(code>=300&&code<400)return emit(fd,"REDIRECT_REFUSED");
 if(code!=200)return emit(fd,"UPSTREAM_UNAVAILABLE");
 char *length=strstr(buffer,"content-length: ");
 if(!length||length>=body)return emit(fd,"TRANSPORT_ERROR");
 length+=16;char *lengthEnd=NULL;long declared=strtol(length,&lengthEnd,10);
 if(!lengthEnd||lengthEnd==length||declared<0||lengthEnd[0]!='\\r'||lengthEnd[1]!='\\n')return emit(fd,"TRANSPORT_ERROR");
 body+=4;size_t bytes=len-(size_t)(body-buffer);
 if((unsigned long)declared!=bytes||strlen(body)!=bytes)return emit(fd,"TRANSPORT_ERROR");
 if(bytes>1024)return emit(fd,"BODY_LIMIT");
 // Exact fixed response grammar, not an arbitrary JSON parser.
 if(strcmp(body,"{\\"version\\":\\"fixture-v1\\",\\"value\\":7}")==0)return emit(fd,"ACCEPTED");
 if(strcmp(body,"{\\"version\\":\\"fixture-v0\\",\\"value\\":7}")==0)return emit(fd,"STALE_REVISION");
 if(strcmp(body,"{\\"version\\":\\"fixture-v1\\",\\"value\\":\\"bad\\"}")==0)return emit(fd,"INVALID_SCHEMA");
 return emit(fd,"INVALID_JSON");
}
`;
const goModule='module testlab.local/fixed-dependency-simulation\n\ngo 1.27.5\n';
const sources={javascript:{name:'client.mjs',source:nodeSource},typescript:{name:'client.ts',source:tsSource},python:{name:'client.py',source:pythonSource},java:{name:'Fixture.java',source:javaSource},go:{name:'client.go',source:goSource},csharp:{name:'Fixture.cs',source:csharpSource},php:{name:'client.php',source:phpSource},c:{name:'client.c',source:nativeSocketSource},cpp:{name:'client.cpp',source:nativeSocketSource}};
export const fixedDependencySimulationLanguages=Object.freeze(Object.keys(sources).sort());
const okay=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path,max=512*1024*1024){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Pinned native executable required');
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>max)throw Error('Toolchain artifact budget');
 let n=0;const h=createHash('sha256');for await(const chunk of createReadStream(resolved)){n+=chunk.length;if(n>max)throw Error('Toolchain budget');h.update(chunk);}
 const after=await lstat(resolved);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Toolchain changed');return {path:resolved,sha256:h.digest('hex')};
}
export async function registerFixedDependencyToolchain({language,signal,binaryPath}={}){
 if(!Object.hasOwn(sources,language)||signal?.aborted)throw Error('Unregistered local dependency toolchain');
 if(['c','cpp'].includes(language)){
  const native=await registerNativeInterfaceToolchain({signal}),compiler=native.compilers.find(x=>x.language===language),body={language,binary:compiler.components[0],extra:[],native,sourceSha256:hash(nativeSocketSource),fixtureSha256:hash(JSON.stringify(fixtures)),configurationSha256:hash(JSON.stringify(['-std='+(language==='c'?'c11':'c++17'),'-O2','-g0','-Wall','-Wextra','-Werror','-fno-ident','-Wl,--build-id=none','FIXED_LOOPBACK_CONTENT_LENGTH']))};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(language==='typescript'){
  const nodeArtifact=await registerFixedNodeArtifact(language,signal),body={language,binary:nodeArtifact.node.binary,extra:[],version:nodeArtifact.node.version,nodeArtifact,sourceSha256:hash(tsSource),fixtureSha256:hash(JSON.stringify(fixtures)),emittedSha256:hash(emitFixedNodeArtifact(language,tsSource))};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(language==='php'){
  const php=await registerDynamicNativeStaticToolchain({language:'php',signal}),body={language,binary:php.binary,extra:[],version:php.version,sourceSha256:hash(phpSource),fixtureSha256:hash(JSON.stringify(fixtures)),php};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(language==='csharp'){
  const csharp=await registerCSharpIntervalToolchain({signal}),body={language,binary:csharp.native.binary,extra:[],version:csharp.native.sdk,sourceSha256:hash(csharpSource),fixtureSha256:hash(JSON.stringify(fixtures)),csharp,configurationSha256:hash(csharpRuntime)};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 const binary=await pin(language==='javascript'?process.execPath:language==='python'?(process.env.TESTLAB_PYTHON_SCALAR_BIN??'/usr/bin/python3'):language==='java'?process.env.TESTLAB_JAVA_BIN:(binaryPath??process.env.TESTLAB_GO_DEPENDENCY_BIN));
 const version=await runBoundedProcess({binary:binary.path,args:language==='go'?['version']:['--version'],timeoutMs:10000,signal});
 if(!okay(version))throw Error('Native tool version unconfirmed');
 const extra=[];
 if(language==='java'){
  const jdk=dirname(dirname(binary.path));extra.push(await pin(join(jdk,'bin/javac')),await pin(join(jdk,'lib/modules')),await pin(join(jdk,'lib/server/libjvm.so')));
 }else if(language==='go'&&!/go version go1\.27\.5\b/.test(version.output))throw Error('Go version unregistered');
 const body={language,binary,extra,version:version.output.trim(),sourceSha256:hash(sources[language].source),...(language==='go'?{moduleSha256:hash(goModule)}:{}),fixtureSha256:hash(JSON.stringify(fixtures))};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
async function observeEndpoint(fixture,invoke){
 let requests=0,unexpected=0;
 const server=createServer((req,res)=>{
  requests++;if(req.method!=='GET'||req.url!=='/fixture'){unexpected++;res.writeHead(400);res.end();return;}
  if(requests!==1){unexpected++;res.writeHead(409);res.end();return;}
  if(fixture.expected==='TIMEOUT')return; // closed by the bounded fixture supervisor after native timeout.
  const headers={'content-type':'application/json','connection':'close','content-length':Buffer.byteLength(fixture.body)};
  if(fixture.expected==='REDIRECT_REFUSED')headers.location='/refused';
  res.writeHead(fixture.status,headers);res.end(fixture.body);
 });
 server.requestTimeout=3000;server.headersTimeout=3000;server.maxConnections=2;
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 try{
  const result=await invoke(server.address().port);
  return {status:okay(result)?result.output.trim():'CLIENT_UNCONFIRMED',requests,unexpected};
 }finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
}
// Exactly built-in client and provider fixtures, ephemeral disposable local
// endpoint only. No user code, URL, API key or external dependency access.
export async function runFixedDependencySimulation(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(sources,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||input.signal?.aborted)return block('UNREGISTERED_SIMULATION_INPUT');
 const {language,revisionSha256,signal}=input,source=sources[language];let tool;
 try{tool=await registerFixedDependencyToolchain({language,signal});}catch{return block('TOOLCHAIN_UNAVAILABLE');}
 if(input.expectedToolchainSha256!==undefined&&input.expectedToolchainSha256!==tool.toolchainSha256)return block('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-local-dependency-'));
 try{
  const file=join(cwd,source.name);await writeFile(file,source.source,{mode:0o600,flag:'wx'});
  let command=tool.binary.path,args=language==='python'?['-I','-B',file]:language==='php'?['-n',file]:[file],artifact=null;
  if(language==='typescript'){
   const emitted=join(cwd,'client.cjs');await writeFile(emitted,emitFixedNodeArtifact(language,tsSource),{mode:0o400,flag:'wx'});artifact=await pin(emitted);
   if(artifact.sha256!==tool.emittedSha256||!okay(await runBoundedProcess({binary:command,args:['--check',emitted],cwd,signal,timeoutMs:5000})))return block('FIXED_CLIENT_COMPILE_UNCONFIRMED');args=[emitted];
  }else if(['c','cpp'].includes(language)){
   command=join(cwd,'client');args=[];
   const c=await runBoundedProcess({binary:tool.binary.path,args:['-std='+(language==='c'?'c11':'c++17'),'-O2','-g0','-Wall','-Wextra','-Werror','-fno-ident','-Wl,--build-id=none','-o',command,source.name],cwd,timeoutMs:30000,signal});
   if(!okay(c))return block('FIXED_CLIENT_COMPILE_UNCONFIRMED');artifact=await pin(command);
  }else if(language==='java'){
   const c=await runBoundedProcess({binary:tool.extra[0].path,args:['-d',cwd,file],cwd,timeoutMs:30000,signal});if(!okay(c))return block('FIXED_CLIENT_COMPILE_UNCONFIRMED');
   args=['-classpath',cwd,'Fixture'];artifact=await pin(join(cwd,'Fixture.class'));
  }else if(language==='csharp'){
   const native=tool.csharp.native,runtime=join(cwd,'Fixture.runtimeconfig.json'),output=join(cwd,'Fixture.dll');await writeFile(runtime,csharpRuntime,{mode:0o600,flag:'wx'});
   const c=await runBoundedProcess({binary:'/usr/bin/env',args:[...dotnetEnvironment(tool.binary.path,cwd),tool.binary.path,'exec','--runtimeconfig',runtime,'--depsfile',native.cscDeps.path,native.csc.path,'-nologo','-target:exe','-out:'+output,'-nostdlib+','-deterministic+','-nullable:enable','-langversion:12',...native.references.map(r=>'-reference:'+r.path),file],cwd,timeoutMs:30000,signal});
   if(!okay(c))return block('FIXED_CLIENT_COMPILE_UNCONFIRMED');
   args=['exec','--runtimeconfig',runtime,output];artifact=await pin(output);
  }else if(language==='go'){
   const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});const c=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,tool.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',join(cwd,'client'),'.'],cwd,timeoutMs:120000,signal});if(!okay(c))return block('FIXED_CLIENT_COMPILE_UNCONFIRMED');
   command=join(cwd,'client');args=[];artifact=await pin(command);
  }
  const reports=[];
  for(const [fixtureId,fixture] of Object.entries(fixtures)){
   if(signal?.aborted)return block('CANCELLED');
   const observed=await observeEndpoint(fixture,port=>runBoundedProcess({binary:'/usr/bin/env',args:['HTTP_PROXY=','HTTPS_PROXY=','ALL_PROXY=','NO_PROXY=127.0.0.1','NODE_USE_ENV_PROXY=0',...(language==='csharp'?dotnetEnvironment(command,cwd):language==='php'?tool.php.environment.map(x=>x.replaceAll('<private-fixture>',cwd)):[]),command,...args,String(port)],cwd,timeoutMs:15000,outputLimit:4096,signal}));
   reports.push({fixtureId,expectedStatus:fixture.expected,...observed,matched:observed.status===fixture.expected&&observed.requests===1&&observed.unexpected===0});
  }
  if(signal?.aborted||hash(await readFile(file))!==tool.sourceSha256||(language==='go'&&hash(await readFile(join(cwd,'go.mod')))!==tool.moduleSha256)||(language==='csharp'&&hash(await readFile(join(cwd,'Fixture.runtimeconfig.json')))!==tool.configurationSha256)||(artifact&&(await pin(artifact.path)).sha256!==artifact.sha256)||(await registerFixedDependencyToolchain({language,signal})).toolchainSha256!==tool.toolchainSha256)return block('SIMULATION_EVIDENCE_CHANGED');
  return {status:reports.every(r=>r.matched)?'FIXED_DEPENDENCY_SIMULATION_MATCHED':'FIXED_DEPENDENCY_SIMULATION_MISMATCH',language,revisionSha256,toolchainSha256:tool.toolchainSha256,fixtureSha256:tool.fixtureSha256,artifactSha256:artifact?.sha256??null,scope:{fixtureId:'fixed-local-dependency-suite',revisionSha256,toolchainSha256:tool.toolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.fixtureSha256},reports,simulationScope:'DISPOSABLE_LOCAL_LOOPBACK_ONLY',...flags};
 }catch{return block('SIMULATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}

export function validateFixedDependencySimulationReport(report,language,revisionSha256,toolchainSha256){
 if(!report||!Object.hasOwn(sources,language)||report.language!==language||report.revisionSha256!==revisionSha256||report.toolchainSha256!==toolchainSha256||
 report.fixtureSha256!==hash(JSON.stringify(fixtures))||report.simulationScope!=='DISPOSABLE_LOCAL_LOOPBACK_ONLY'||report.executedCustomerSource!==false||report.externalServiceCalled!==false||
 report.deploymentAuthorized!==false||report.productionReady!==false||report.scope?.sourceSha256!==hash(sources[language].source)||report.scope.configurationSha256!==report.fixtureSha256||
 (language==='typescript'?report.artifactSha256!==hash(emitFixedNodeArtifact(language,tsSource)):['java','go','csharp','c','cpp'].includes(language)?typeof report.artifactSha256!=='string'||!sha.test(report.artifactSha256):report.artifactSha256!==null)||!Array.isArray(report.reports)||report.reports.length!==Object.keys(fixtures).length)return false;
 const expected=Object.entries(fixtures);
 for(const [i,row] of report.reports.entries()){
  const [fixtureId,fixture]=expected[i];if(!row||Object.keys(row).sort().join(',')!=='expectedStatus,fixtureId,matched,requests,status,unexpected'||row.fixtureId!==fixtureId||row.expectedStatus!==fixture.expected||
   ![...Object.values(fixtures).map(x=>x.expected),'TRANSPORT_ERROR','CLIENT_UNCONFIRMED'].includes(row.status)||!Number.isSafeInteger(row.requests)||row.requests<0||!Number.isSafeInteger(row.unexpected)||row.unexpected<0||
   row.matched!==(row.status===fixture.expected&&row.requests===1&&row.unexpected===0))return false;
 }
 return report.status===(report.reports.every(r=>r.matched)?'FIXED_DEPENDENCY_SIMULATION_MATCHED':'FIXED_DEPENDENCY_SIMULATION_MISMATCH');
}
