import {createHash} from 'node:crypto';
const MAX=4*1024*1024,MAX_SYMBOLS=8192,MAX_SECTIONS=128,MAX_RELOCS=4096;
const hash=x=>createHash('sha256').update(x).digest('hex');
function bounds(b,offset,length){
 if(!Number.isSafeInteger(offset)||!Number.isSafeInteger(length)||offset<0||length<0||offset>b.length||length>b.length-offset)throw Error('Object range outside artifact');
 return offset;
}
function ascii(bytes){if(bytes.some(x=>x<32||x>126))throw Error('Invalid object name');return bytes.toString('ascii');}
function shortName(b,offset,n){const s=b.subarray(bounds(b,offset,n),offset+n),end=s.indexOf(0);return ascii(end<0?s:s.subarray(0,end));}
function stringAt(b,offset,limit){
 if(offset<0||offset>=limit||limit>b.length)throw Error('Invalid string offset');const end=b.indexOf(0,offset);
 if(end<0||end>=limit||end-offset>512)throw Error('Object name budget');return ascii(b.subarray(offset,end));
}
function coff(b){
 bounds(b,0,20);
 const machine=b.readUInt16LE(0),count=b.readUInt16LE(2),timestamp=b.readUInt32LE(4),symOffset=b.readUInt32LE(8),symCount=b.readUInt32LE(12),optional=b.readUInt16LE(16);
 if(![0x8664,0xaa64].includes(machine)||optional!==0||count<1||count>MAX_SECTIONS||symCount<1||symCount>MAX_SYMBOLS||symOffset<20+count*40)throw Error('Unregistered 64-bit COFF object');
 bounds(b,20,count*40);bounds(b,symOffset,symCount*18);
 const stringBase=symOffset+symCount*18;bounds(b,stringBase,4);const stringSize=b.readUInt32LE(stringBase);
 if(stringSize<4||stringSize>1024*1024)throw Error('Invalid COFF string table');bounds(b,stringBase,stringSize);
 const longName=offset=>{if(offset<4||offset>=stringSize)throw Error('Invalid COFF name offset');return stringAt(b,stringBase+offset,stringBase+stringSize);};
 const symbols=[],byIndex=new Map();
 for(let i=0;i<symCount;){
  const o=symOffset+i*18,aux=b[o+17],name=b.readUInt32LE(o)===0?longName(b.readUInt32LE(o+4)):shortName(b,o,8),section=b.readInt16LE(o+12);
  if(!name||i+aux>=symCount||section< -2||section>count)throw Error('Invalid COFF symbol');
  const symbol={index:i,name,section,value:b.readUInt32LE(o+8),type:b.readUInt16LE(o+14),storageClass:b[o+16]};
  symbols.push(symbol);byIndex.set(i,symbol);i+=1+aux;
 }
 const sections=[],relocations=[];let total=0;
 for(let i=0;i<count;i++){
  const o=20+i*40,rawName=shortName(b,o,8),name=/^\/\d+$/.test(rawName)?longName(Number(rawName.slice(1))):rawName;
  const size=b.readUInt32LE(o+16),offset=b.readUInt32LE(o+20),reloc=b.readUInt32LE(o+24),n=b.readUInt16LE(o+32),characteristics=b.readUInt32LE(o+36);
  if(!name||n===0xffff||total+n>MAX_RELOCS)throw Error('COFF section/relocation budget');total+=n;
  if(size&&!(characteristics&0x80)){if(offset<20+count*40||offset+size>symOffset)throw Error('COFF section overlaps header or symbols');bounds(b,offset,size);}
  if(n){if(reloc<20+count*40||reloc+n*10>symOffset)throw Error('COFF relocation overlaps header or symbols');bounds(b,reloc,n*10);}
  sections.push({index:i+1,name,size,characteristics});
  for(let j=0;j<n;j++){
   const p=reloc+j*10,address=b.readUInt32LE(p),symbolIndex=b.readUInt32LE(p+4),type=b.readUInt16LE(p+8),symbol=byIndex.get(symbolIndex);
   if(!symbol||address>=size)throw Error('Invalid COFF relocation');
   relocations.push({section:i+1,address,type,target:symbol.name,targetSection:symbol.section});
  }
 }
 return {format:machine===0x8664?'COFF_AMD64_OBJECT':'COFF_ARM64_OBJECT',bits:64,machine:machine===0x8664?'x86_64':'arm64',timestamp,sections,symbols,relocations};
}
function mach(b){
 bounds(b,0,32);
 const cpu=b.readUInt32LE(4),fileType=b.readUInt32LE(12),commands=b.readUInt32LE(16),commandBytes=b.readUInt32LE(20);
 if(![0x01000007,0x0100000c].includes(cpu)||fileType!==1||commands<1||commands>128||commandBytes>1024*1024)throw Error('Unregistered 64-bit Mach-O object');
 bounds(b,32,commandBytes);const end=32+commandBytes;let pos=32,symtab=null;const sections=[];
 for(let i=0;i<commands;i++){
  bounds(b,pos,8);const cmd=b.readUInt32LE(pos),size=b.readUInt32LE(pos+4);
  if(size<8||size%8||pos+size>end)throw Error('Invalid Mach-O load command');
  if(cmd===0x19){
   if(size<72)throw Error('Invalid Mach-O segment');const n=b.readUInt32LE(pos+64);
   if(sections.length+n>MAX_SECTIONS||72+n*80!==size)throw Error('Mach-O section budget');
   for(let j=0;j<n;j++){
    const o=pos+72+j*80,name=shortName(b,o,16),segment=shortName(b,o+16,16),length=b.readBigUInt64LE(o+40),offset=b.readUInt32LE(o+48),reloc=b.readUInt32LE(o+56),nreloc=b.readUInt32LE(o+60),flags=b.readUInt32LE(o+64);
    if(!name||!segment||length>BigInt(MAX)||nreloc>MAX_RELOCS)throw Error('Mach-O section range');
    if(length&&![1,12,18].includes(flags&0xff)){if(offset<end)throw Error('Mach-O section overlaps load commands');bounds(b,offset,Number(length));}if(nreloc){if(reloc<end)throw Error('Mach-O relocation overlaps load commands');bounds(b,reloc,nreloc*8);}
    sections.push({index:sections.length+1,name,segment,size:Number(length),flags,reloc,nreloc});
   }
  }else if(cmd===2){if(symtab||size!==24)throw Error('Invalid Mach-O symbol command');symtab={offset:b.readUInt32LE(pos+8),count:b.readUInt32LE(pos+12),strings:b.readUInt32LE(pos+16),stringSize:b.readUInt32LE(pos+20)};}
  pos+=size;
 }
 if(pos!==end||!symtab||symtab.count<1||symtab.count>MAX_SYMBOLS||symtab.stringSize<1||symtab.stringSize>1024*1024||!sections.length)throw Error('Mach-O symbol inventory missing');
 if(symtab.offset<end||symtab.strings<symtab.offset+symtab.count*16)throw Error('Mach-O symbol overlaps metadata');
 bounds(b,symtab.offset,symtab.count*16);bounds(b,symtab.strings,symtab.stringSize);
 const symbols=[];
 for(let i=0;i<symtab.count;i++){
  const o=symtab.offset+i*16,index=b.readUInt32LE(o),type=b[o+4],section=b[o+5],value=b.readBigUInt64LE(o+8);
  if(index>=symtab.stringSize||section>sections.length||!index)throw Error('Mach-O symbol bounds');
  const name=stringAt(b,symtab.strings+index,symtab.strings+symtab.stringSize);if(!name)throw Error('Empty Mach-O symbol');
  symbols.push({index:i,name,type,section,value:value.toString(10)});
 }
 const relocations=[];let total=0;
 for(const section of sections){total+=section.nreloc;if(total>MAX_RELOCS)throw Error('Mach-O relocation inventory budget');
  for(let j=0;j<section.nreloc;j++){
   const p=section.reloc+j*8,address=b.readInt32LE(p),info=b.readUInt32LE(p+4),symbolIndex=info&0xffffff,external=Boolean((info>>>27)&1),type=info>>>28;
   if(address<0||address>=section.size)throw Error('Unsupported scattered or invalid Mach-O relocation');
   const target=external?symbols[symbolIndex]:sections[symbolIndex-1];if(!target)throw Error('Invalid Mach-O relocation target');
   relocations.push({section:section.index,address,type,external,target:target.name,targetSection:external?target.section:target.index});
  }
 }
 return {format:cpu===0x01000007?'MACH_O_X86_64_OBJECT':'MACH_O_ARM64_OBJECT',bits:64,machine:cpu===0x01000007?'x86_64':'arm64',sections:sections.map(({reloc,nreloc,...s})=>s),symbols,relocations};
}
export function inspectCrossPlatformObject(bytes){
 if(!(bytes instanceof Uint8Array)||bytes.byteLength<20||bytes.byteLength>MAX)throw Error('Unsupported binary object size');
 const b=Buffer.from(bytes),result=b.readUInt32LE(0)===0xfeedfacf?mach(b):coff(b);
 return {...result,artifactSha256:hash(b),executed:false,productionReady:false,deploymentAuthorized:false,sourceCorrespondence:'NOT_EVALUATED'};
}
