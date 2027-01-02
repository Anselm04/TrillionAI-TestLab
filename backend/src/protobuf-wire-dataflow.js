import {createHash} from 'node:crypto';
const hash=x=>createHash('sha256').update(x).digest('hex');
const fields=new Map([[1,{name:'id',wire:0}],[2,{name:'name',wire:2}],[3,{name:'active',wire:0}],[4,{name:'tags',wire:2,repeated:true}],[5,{name:'delta',wire:0}]]);
// Bounded fixed Account fixture field-flow decoder. Unknown fields,
// duplicates of singular fields, noncanonical integers and unsupported
// wire forms are rejected, not silently made into a semantic pass.
export function observeFixedProtobufFieldFlow(input){
 if(!(input instanceof Uint8Array)||input.length<1||input.length>1024)return {status:'FIELD_FLOW_REJECTED'};
 try{
  const b=Buffer.from(input),rows=[],seen=new Map();let p=0;
  function readVarint(max=0xffffffff){
   let n=0n,shift=0n,start=p;
   for(let i=0;i<5;i++){if(p>=b.length)throw Error('Truncated varint');const x=b[p++];n|=BigInt(x&127)<<shift;
    if(!(x&128)){if(n>BigInt(max)||(p-start>1&&(x&127)===0))throw Error('Noncanonical or oversized varint');return Number(n);}shift+=7n;}
   throw Error('Varint budget');
  }
  while(p<b.length){
   const startByte=p,key=readVarint(),tagEndByte=p,number=Math.floor(key/8),wireType=key&7,field=fields.get(number);
   if(!field||wireType!==field.wire)throw Error('Unknown or incorrect field wire type');
   const occurrence=seen.get(number)??0;if((occurrence&&!field.repeated)||occurrence>=8||rows.length>=16)throw Error('Duplicate or excess field');seen.set(number,occurrence+1);
   let payloadStartByte=p,value;
   if(wireType===0){
    value=readVarint(number===3?1:number===5?0x7fffffff:0xffffffff);
   }else{
    const size=readVarint(128);payloadStartByte=p;if(p+size>b.length)throw Error('Truncated length');
    value=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b.subarray(p,p+size));p+=size;
   }
   rows.push({fieldNumber:number,field:field.name,occurrence,wireType,startByte,tagEndByte,payloadStartByte,endByte:p,payloadSha256:hash(b.subarray(payloadStartByte,p)),rawValue:value});
  }
  if(![1,2,3,5].every(n=>seen.get(n)===1)||!seen.has(4))throw Error('Incomplete fixed fixture');
  return {status:'FIELD_FLOW_OBSERVED',wireSha256:hash(b),bytes:b.length,fields:rows};
 }catch{return {status:'FIELD_FLOW_REJECTED'};}
}
