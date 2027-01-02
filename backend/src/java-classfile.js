import {createHash} from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest('hex');
const maxBytes=4*1024*1024;
class Reader{
 constructor(bytes){this.bytes=bytes;this.at=0;}
 take(n){if(!Number.isSafeInteger(n)||n<0||n>this.bytes.length-this.at)throw Error('Truncated classfile');const v=this.bytes.subarray(this.at,this.at+n);this.at+=n;return v;}
 u1(){return this.take(1)[0];}u2(){return this.take(2).readUInt16BE();}u4(){return this.take(4).readUInt32BE();}
 end(){if(this.at!==this.bytes.length)throw Error('Unexpected classfile bytes');}
}
// JVMS modified UTF-8 uses nonzero ASCII, a dedicated NUL encoding,
// and UTF-16 code units. String constants are never exported.
function mutf8(bytes){
 const chars=[];
 for(let i=0;i<bytes.length;){
  const a=bytes[i++];let code;
  if(a>=1&&a<=0x7f)code=a;
  else if(a>=0xc0&&a<=0xdf){if(i>=bytes.length)throw Error('Invalid modified UTF-8');const b=bytes[i++];if((b&0xc0)!==0x80)throw Error('Invalid modified UTF-8');code=((a&31)<<6)|(b&63);if(code<0x80&&!(a===0xc0&&b===0x80))throw Error('Overlong modified UTF-8');}
  else if(a>=0xe0&&a<=0xef){if(i+1>=bytes.length)throw Error('Invalid modified UTF-8');const b=bytes[i++],c=bytes[i++];if((b&0xc0)!==0x80||(c&0xc0)!==0x80)throw Error('Invalid modified UTF-8');code=((a&15)<<12)|((b&63)<<6)|(c&63);if(code<0x800)throw Error('Overlong modified UTF-8');}
  else throw Error('Invalid modified UTF-8');
  chars.push(String.fromCharCode(code));
 }
 return chars.join('');
}
function symbol(s){if(typeof s!=='string'||!s.length||s.length>1024||/[\x00-\x1f\x7f]/.test(s))throw Error('Invalid classfile symbol');return s;}
function descriptor(s,method=false){
 symbol(s);let i=0;
 function field(allowVoid=false){let dims=0;while(s[i]==='['){if(++dims>255)throw Error('Descriptor array budget');i++;}const t=s[i++];if(t==='V'&&allowVoid&&!dims)return;if('BCDFIJSZ'.includes(t??'')&&t)return;
  if(t==='L'){const end=s.indexOf(';',i);if(end<0||end===i||/[.;\[()]/.test(s.slice(i,end))||s.slice(i,end).split('/').some(x=>!x))throw Error('Invalid object descriptor');i=end+1;return;}throw Error('Invalid field descriptor');}
 if(method){if(s[i++]!=='(')throw Error('Invalid method descriptor');let n=0;while(s[i]!==')'){if(i>=s.length||++n>255)throw Error('Method descriptor budget');field();}i++;field(true);}
 else field();
 if(i!==s.length)throw Error('Trailing descriptor bytes');return s;
}
function readPool(r){
 const count=r.u2();if(count<1||count>16384)throw Error('Constant pool budget');
 const entries=Array(count).fill(null),counts={};
 for(let i=1;i<count;i++){
  const t=r.u1();counts[t]=(counts[t]??0)+1;
  let e={tag:t};
  if(t===1)e.value=mutf8(r.take(r.u2()));
  else if(t===3||t===4)r.take(4);
  else if(t===5||t===6){r.take(8);if(i+1>=count)throw Error('Invalid wide constant');entries[i++]=e;continue;}
  else if([7,8,16,19,20].includes(t))e.a=r.u2();
  else if([9,10,11,12,17,18].includes(t)){e.a=r.u2();e.b=r.u2();}
  else if(t===15){e.kind=r.u1();e.a=r.u2();}
  else throw Error('Unsupported constant pool tag');
  entries[i]=e;
 }
 const ref=(i,tags)=>{if(!Number.isSafeInteger(i)||i<1||i>=count||!entries[i]||!tags.includes(entries[i].tag))throw Error('Invalid constant pool reference');return entries[i];};
 const utf=i=>ref(i,[1]).value;
 const cls=i=>symbol(utf(ref(i,[7]).a));
 const nat=(i,method)=>{const e=ref(i,[12]);return {name:symbol(utf(e.a)),descriptor:descriptor(utf(e.b),method)};};
 for(const e of entries.filter(Boolean)){
  if([7,8,19,20].includes(e.tag)){ref(e.a,[1]);}
  else if(e.tag===16)descriptor(utf(e.a),true);
  else if([9,10,11].includes(e.tag)){ref(e.a,[7]);nat(e.b,e.tag!==9);}
  else if(e.tag===12){symbol(utf(e.a));const d=utf(e.b);descriptor(d,d.startsWith('('));}
  else if(e.tag===17||e.tag===18)nat(e.b,e.tag===18);
  else if(e.tag===15){const k=e.kind;if(k<1||k>9)throw Error('Invalid method handle kind');ref(e.a,k<=4?[9]:k===9?[11]:k===6||k===7?[10,11]:[10]);}
 }
 return {count,counts,ref,utf,cls,nat};
}
function instructions(code,pool){
 const r=new Reader(code),list=[],edges=[],invocations=[];
 const target=(pc,offset)=>{if(!Number.isSafeInteger(offset))throw Error('Invalid branch offset');edges.push({from:pc,to:pc+offset});if(edges.length>32768)throw Error('Branch budget');};
 const cp=(op,index,pc)=>{
  if(op===0x12||op===0x13){const e=pool.ref(index,[3,4,7,8,15,16,17]);if(e.tag===17&&['J','D'].includes(pool.nat(e.b,false).descriptor))throw Error('Invalid ldc dynamic category');}
  else if(op===0x14){const e=pool.ref(index,[5,6,17]);if(e.tag===17&&!['J','D'].includes(pool.nat(e.b,false).descriptor))throw Error('Invalid ldc2 dynamic category');}
  else if(op>=0xb2&&op<=0xb5)pool.ref(index,[9]);
  else if(op>=0xb6&&op<=0xba){const e=pool.ref(index,op===0xb6?[10]:op===0xb9?[11]:op===0xba?[18]:[10,11]),n=pool.nat(e.b,true);invocations.push({pc,kind:op===0xba?'DYNAMIC':'DECLARED',owner:op===0xba?null:pool.cls(e.a),name:n.name,descriptor:n.descriptor});}
  else pool.ref(index,[7]);
 };
 while(r.at<code.length){
  const pc=r.at,op=r.u1();if(list.length>=32768||op>0xc9||[0xa8,0xa9,0xc9].includes(op))throw Error('Unsupported bytecode instruction');
  if(op===0xaa||op===0xab){
   while(r.at%4!==0)if(r.u1()!==0)throw Error('Invalid switch padding');
   target(pc,r.take(4).readInt32BE());
   if(op===0xaa){const low=r.take(4).readInt32BE(),high=r.take(4).readInt32BE(),n=high-low+1;if(n<1||n>4096)throw Error('Invalid tableswitch extent');for(let j=0;j<n;j++)target(pc,r.take(4).readInt32BE());}
   else{const n=r.take(4).readInt32BE();if(n<0||n>4096)throw Error('Invalid lookupswitch extent');let prev=-2147483649;for(let j=0;j<n;j++){const k=r.take(4).readInt32BE();if(k<=prev)throw Error('Unsorted lookupswitch keys');prev=k;target(pc,r.take(4).readInt32BE());}}
  }else if(op===0xc4){const wide=r.u1();if(wide===0x84)r.take(4);else if(wide>=0x15&&wide<=0x19||wide>=0x36&&wide<=0x3a)r.take(2);else throw Error('Invalid wide instruction');}
  else if(op>=0x99&&op<=0xa7||op===0xc6||op===0xc7)target(pc,r.take(2).readInt16BE());
  else if(op===0xc8)target(pc,r.take(4).readInt32BE());
  else if(op===0x12)cp(op,r.u1(),pc);
  else if([0x13,0x14,0xbb,0xbd,0xc0,0xc1].includes(op)||op>=0xb2&&op<=0xb8)cp(op,r.u2(),pc);
  else if(op===0xb9||op===0xba){cp(op,r.u2(),pc);const a=r.u1(),b=r.u1();if(b!==0||op===0xb9&&a===0||op===0xba&&a!==0)throw Error('Invalid invoke operand');}
  else if(op===0xc5){cp(op,r.u2(),pc);if(r.u1()===0)throw Error('Invalid array dimensions');}
  else if(op===0xbc){const t=r.u1();if(t<4||t>11)throw Error('Invalid primitive array type');}
  else if(op===0x11||op===0x84)r.take(2);
  else if(op===0x10||op>=0x15&&op<=0x19||op>=0x36&&op<=0x3a)r.take(1);
  list.push({pc,opcode:op,length:r.at-pc});
 }
 const starts=new Set(list.map(x=>x.pc));if(edges.some(e=>!starts.has(e.to)))throw Error('Branch target not an instruction boundary');
 return {instructions:list,branches:edges,invocations,starts};
}
// Bounded structural observation, not the JVM type verifier, linker or
// decompiler. Unknown attributes are accounted but their meaning is not
// asserted. No class loading or execution is performed.
export function inspectJavaClassfile(bytes){
 if(!(bytes instanceof Uint8Array)||bytes.length<24||bytes.length>maxBytes)throw Error('Java classfile byte budget');
 const r=new Reader(Buffer.from(bytes));if(r.u4()!==0xcafebabe)throw Error('Invalid classfile magic');
 const minor=r.u2(),major=r.u2();if(major<52||major>65||minor!==0)throw Error('Unsupported Java classfile version');
 const pool=readPool(r),accessFlags=r.u2(),className=pool.cls(r.u2()),superIndex=r.u2(),superClass=superIndex?pool.cls(superIndex):null;
 const interfaces=[],interfaceCount=r.u2();if(interfaceCount>1024)throw Error('Interface budget');for(let i=0;i<interfaceCount;i++)interfaces.push(pool.cls(r.u2()));
 const attributes=(reader,where,methodFlags=0)=>{
  const count=reader.u2();if(count>1024)throw Error('Attribute budget');
  let code=null,sourceFile=null;const unknown=[];
  for(let i=0;i<count;i++){
   const name=symbol(pool.utf(reader.u2())),len=reader.u4(),offset=reader.at,a=new Reader(reader.take(len));
   if(name==='Code'&&where==='method'){
    if(code||methodFlags&(0x0100|0x0400))throw Error('Unexpected Code attribute');
    const maxStack=a.u2(),maxLocals=a.u2(),codeLength=a.u4(),fileOffset=offset+a.at;if(codeLength<1||codeLength>65535)throw Error('Code length budget');
    const b=a.take(codeLength),decoded=instructions(b,pool),exceptions=[],n=a.u2();if(n>4096)throw Error('Exception table budget');
    for(let j=0;j<n;j++){const start=a.u2(),end=a.u2(),handler=a.u2(),catchIndex=a.u2();if(start>=end||!decoded.starts.has(start)||end!==codeLength&&!decoded.starts.has(end)||!decoded.starts.has(handler))throw Error('Invalid exception range');exceptions.push({start,end,handler,catchClass:catchIndex?pool.cls(catchIndex):null});}
    const nested=a.u2(),lines=[],unparsed=[];if(nested>1024)throw Error('Code attribute budget');
    for(let j=0;j<nested;j++){const n=symbol(pool.utf(a.u2())),l=a.u4(),b=new Reader(a.take(l));if(n==='LineNumberTable'){const count=b.u2();if(count>8192||lines.length+count>8192)throw Error('Line number budget');for(let k=0;k<count;k++){const pc=b.u2(),line=b.u2();if(!decoded.starts.has(pc))throw Error('Invalid source line anchor');lines.push({pc,line});}b.end();}else {if(['Code','SourceFile'].includes(n))throw Error('Misplaced known attribute');unparsed.push({name:n,length:l});}}
    a.end();code={fileOffset,codeLength,codeSha256:hash(b),maxStack,maxLocals,instructions:decoded.instructions,branches:decoded.branches,invocations:decoded.invocations,exceptions,lines,unparsed};
   }else if(name==='SourceFile'&&where==='class'){if(sourceFile!==null||len!==2)throw Error('Invalid source file attribute');sourceFile=symbol(pool.utf(a.u2()));a.end();}
   else {if(['Code','SourceFile','LineNumberTable'].includes(name))throw Error('Misplaced known attribute');unknown.push({name,length:len});}
  }
  if(where==='method'&&!(methodFlags&(0x0100|0x0400))&&!code)throw Error('Missing method Code attribute');
  return {code,sourceFile,unparsed:unknown};
 };
 const fields=[],fieldCount=r.u2();if(fieldCount>1024)throw Error('Field budget');
 for(let i=0;i<fieldCount;i++){const flags=r.u2(),name=symbol(pool.utf(r.u2())),type=descriptor(pool.utf(r.u2()));const a=attributes(r,'field');fields.push({name,descriptor:type,accessFlags:flags,unparsedAttributes:a.unparsed});}
 const methods=[],methodCount=r.u2();if(methodCount>512)throw Error('Method budget');
 let instructionTotal=0,edgeTotal=0,lineTotal=0,exceptionTotal=0;
 for(let i=0;i<methodCount;i++){const flags=r.u2(),name=symbol(pool.utf(r.u2())),type=descriptor(pool.utf(r.u2()),true),a=attributes(r,'method',flags);instructionTotal+=a.code?.instructions.length??0;edgeTotal+=a.code?.branches.length??0;lineTotal+=a.code?.lines.length??0;exceptionTotal+=a.code?.exceptions.length??0;if(instructionTotal>65536||edgeTotal>65536||lineTotal>32768||exceptionTotal>16384)throw Error('Class observation budget');methods.push({name,descriptor:type,accessFlags:flags,code:a.code,unparsedAttributes:a.unparsed});}
 const top=attributes(r,'class');r.end();
 return {status:'CLASSFILE_STRUCTURE_OBSERVED',artifactSha256:hash(bytes),bytes:bytes.length,version:{major,minor},className,superClass,accessFlags,interfaces,constantPool:{count:pool.count,tagCounts:pool.counts},fields,methods,sourceFile:top.sourceFile,unparsedAttributes:top.unparsed,verification:'JVM_TYPE_VERIFIER_NOT_PERFORMED',executed:false,productionReady:false,deploymentAuthorized:false};
}
