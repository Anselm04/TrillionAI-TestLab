import {Session} from 'node:inspector';
import {readFile} from 'node:fs/promises';
// A fixed bounded frame parser. Inputs are generated data, never code.
function decode(a) {
 if(a.length<4){
  return ['SHORT'];
 }
 if(a[0]!==81){
  return ['MAGIC'];
 }
 if(a[1]!==1&&a[1]!==2){
  return ['VERSION'];
 }
 if(a[2]>12){
  return ['SIZE'];
 }
 if(a.length!==a[2]+4){
  return ['LENGTH'];
 }
 let sum=0;
 for(let i=0;i<a.length-1;i++)sum=(sum+a[i])&255;
 if(sum!==a[a.length-1]){
  return ['CHECKSUM'];
 }
 if(a[1]===1){
  if(a[2]===0){
   return ['EMPTY'];
  }
  let total=0;
  for(let i=3;i<a.length-1;i++)total+=a[i];
  return ['TOTAL',total];
 }
 if(a[2]%2!==0){
  return ['PAIR_LENGTH'];
 }
 let value=0;
 for(let i=3;i<a.length-1;i+=2){
  if(a[i]===0){
   return ['ZERO_WEIGHT'];
  }
  value+=a[i]*a[i+1];
 }
 return ['WEIGHTED',value];
}
const {seed,maxCases,seeds}=JSON.parse(await readFile(process.argv[2],'utf8'));
let state=seed>>>0;const next=()=>{state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;};
// V8 may represent an untaken branch as a zero-count nested range,
// rather than reporting positive subranges for the taken branches.
// Sample fixed statement-start positions in the innermost native range.
const ownSource=await readFile(new URL(import.meta.url),'utf8');
const points=[];let at=0;
for(const line of ownSource.split('\n')){
 const first=line.search(/\S/);if(first>=0)points.push(at+first);
 at+=line.length+1;
}
const corpus=[],seen=new Set(),covered=new Set(),rows=[];
const session=new Session(),post=(method,params={})=>new Promise((resolve,reject)=>session.post(method,params,(e,r)=>e?reject(e):resolve(r)));
function mutate(a){
 const b=[...a],mode=next()%5,i=next()%Math.max(1,b.length),v=next()%256;
 if(mode===0&&b.length)b[i]^=1<<(next()%8);
 else if(mode===1&&b.length)b.splice(i,1);
 else if(mode===2&&b.length<24)b.splice(i,0,v);
 else if(mode===3&&b.length)b[i]=v;
 else if(b.length<24)b.push(v);
 // Checksum repair exposes deeper parser paths as well as rejection.
 if(b.length>=4&&next()%2===0)b[b.length-1]=b.slice(0,-1).reduce((x,y)=>(x+y)&255,0);
 return b;
}
try{
 session.connect();await post('Profiler.enable');await post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
 for(let i=0;i<maxCases;i++){
  let a=i<seeds.length?[...seeds[i]]:null;
  if(!a){for(let k=0;k<32;k++){a=mutate(corpus[next()%corpus.length]);if(!seen.has(Buffer.from(a).toString('hex')))break;}}
  const hex=Buffer.from(a).toString('hex');if(seen.has(hex))continue;seen.add(hex);
  const value=decode(a),snapshot=await post('Profiler.takePreciseCoverage');
  const fn=snapshot.result.find(s=>s.url===import.meta.url)?.functions.find(f=>f.functionName==='decode');
  if(!fn)throw Error('No native V8 coverage');
  const ranges=points.filter(p=>{
   const innermost=fn.ranges.filter(r=>p>=r.startOffset&&p<r.endOffset).sort((a,b)=>(a.endOffset-a.startOffset)-(b.endOffset-b.startOffset))[0];
   return innermost?.count>0;
  }).map(p=>p+':'+(p+1)).sort(),gain=ranges.filter(r=>!covered.has(r));
  if(gain.length||!corpus.length){corpus.push(a);for(const r of gain)covered.add(r);}
  rows.push({hex,value,ranges,gain:gain.length});
 }
 console.log(JSON.stringify({rows,covered:covered.size,corpus:corpus.length}));
}finally{try{await post('Profiler.stopPreciseCoverage');await post('Profiler.disable');}finally{session.disconnect();}}
