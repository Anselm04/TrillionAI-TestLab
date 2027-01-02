import {createHash} from 'node:crypto';
const MAX=64*1024*1024,MAX_SECTIONS=128;
const hash=x=>createHash('sha256').update(x).digest('hex');
function range(b,o,n){if(!Number.isSafeInteger(o)||!Number.isSafeInteger(n)||o<0||n<0||o>b.length||n>b.length-o)throw Error('Image range outside artifact');}
const text=(b,o,n)=>{range(b,o,n);const v=b.subarray(o,o+n),end=v.indexOf(0),s=end<0?v:v.subarray(0,end);if(s.some(c=>c<32||c>126))throw Error('Image name invalid');return s.toString('ascii');};
function pe(b){
 range(b,0,64);const header=b.readUInt32LE(0x3c);if(header<64)throw Error('Invalid PE header offset');range(b,header,24);
 if(b.readUInt32LE(header)!==0x4550)throw Error('Invalid PE signature');
 const c=header+4,machine=b.readUInt16LE(c),n=b.readUInt16LE(c+2),optionalSize=b.readUInt16LE(c+16),characteristics=b.readUInt16LE(c+18);
 if(![0x8664,0xaa64].includes(machine)||n<1||n>MAX_SECTIONS||optionalSize<112||optionalSize>4096||!(characteristics&2))throw Error('Unsupported PE image');
 const o=c+20;range(b,o,optionalSize);if(b.readUInt16LE(o)!==0x20b)throw Error('Expected PE32+ image');
 const entry=b.readUInt32LE(o+16),imageBase=b.readBigUInt64LE(o+24),sectionAlignment=b.readUInt32LE(o+32),fileAlignment=b.readUInt32LE(o+36),
 imageSize=b.readUInt32LE(o+56),headerSize=b.readUInt32LE(o+60),subsystem=b.readUInt16LE(o+68),directoryCount=b.readUInt32LE(o+108);
 if(!entry||!imageSize||!headerSize||headerSize>b.length||!sectionAlignment||!fileAlignment||directoryCount>32||112+directoryCount*8>optionalSize)throw Error('Invalid PE optional header');
 const directory=[];for(let i=0;i<directoryCount;i++){const address=b.readUInt32LE(o+112+i*8),size=b.readUInt32LE(o+116+i*8);
  if(size&&i===4)range(b,address,size);else if(size&&(address===0||BigInt(address)+BigInt(size)>BigInt(imageSize)))throw Error('Invalid PE directory range');
  directory.push({index:i,address,size});}
 const table=o+optionalSize;range(b,table,n*40);if(table+n*40>headerSize)throw Error('PE section table outside headers');
 const sections=[];for(let i=0;i<n;i++){
  const s=table+i*40,name=text(b,s,8),virtualSize=b.readUInt32LE(s+8),virtualAddress=b.readUInt32LE(s+12),rawSize=b.readUInt32LE(s+16),rawOffset=b.readUInt32LE(s+20),flags=b.readUInt32LE(s+36);
  if(!name||BigInt(virtualAddress)+BigInt(Math.max(virtualSize,rawSize))>BigInt(imageSize))throw Error('Invalid PE section virtual range');
  if(rawSize){if(rawOffset<headerSize)throw Error('PE section overlaps headers');range(b,rawOffset,rawSize);}
  sections.push({name,virtualAddress,virtualSize,rawOffset,rawSize,executable:Boolean(flags&0x20000000),flags});
 }
 const entrySections=sections.filter(s=>s.executable&&entry>=s.virtualAddress&&entry-s.virtualAddress<s.rawSize&&entry-s.virtualAddress<Math.max(s.virtualSize,s.rawSize));
 if(entrySections.length!==1)throw Error('PE entry not in executable file-backed section');
 const selected=entrySections[0],entryFileOffset=selected.rawOffset+entry-selected.virtualAddress;range(b,entryFileOffset,1);
 return {format:'PE32_PLUS',machine:machine===0x8664?'x86_64':'arm64',bits:64,entryRva:entry,imageBase:imageBase.toString(),entryFileOffset,entrySection:selected.name,subsystem,sections,directory};
}
function mach(b){
 range(b,0,32);const cpu=b.readUInt32LE(4),kind=b.readUInt32LE(12),n=b.readUInt32LE(16),size=b.readUInt32LE(20);
 if(![0x01000007,0x0100000c].includes(cpu)||kind!==2||n<1||n>128||size>1024*1024)throw Error('Unsupported Mach-O executable');
 range(b,32,size);let p=32,main=null,threadEntry=null;const end=p+size,segments=[];let sectionCount=0;
 for(let i=0;i<n;i++){
  range(b,p,8);const cmd=b.readUInt32LE(p),len=b.readUInt32LE(p+4);if(len<8||len%8||p+len>end)throw Error('Mach-O load command range');
  if(cmd===0x19){
   if(len<72)throw Error('Invalid Mach-O segment');
   const name=text(b,p+8,16),vm=b.readBigUInt64LE(p+24),virtualSize=b.readBigUInt64LE(p+32),f=b.readBigUInt64LE(p+40),fs=b.readBigUInt64LE(p+48),maxProtection=b.readUInt32LE(p+56),protection=b.readUInt32LE(p+60),count=b.readUInt32LE(p+64);
   const fileOnlyDebug=name==='__DWARF'&&virtualSize===0n&&maxProtection===0&&protection===0;
   sectionCount+=count;if(!name||sectionCount>MAX_SECTIONS||72+count*80!==len||fs>BigInt(MAX)||f>BigInt(MAX)||(!fileOnlyDebug&&fs>virtualSize))throw Error('Mach-O segment bounds');
   if(fs)range(b,Number(f),Number(fs));
   const sections=[];for(let j=0;j<count;j++){
    const o=p+72+j*80,section=text(b,o,16),segment=text(b,o+16,16),address=b.readBigUInt64LE(o+32),length=b.readBigUInt64LE(o+40),offset=b.readUInt32LE(o+48),flags=b.readUInt32LE(o+64);
    if(segment!==name||!section||(!fileOnlyDebug&&(address<vm||address+length>vm+virtualSize)))throw Error('Mach-O section virtual bounds');
    if(fileOnlyDebug&&[1,12,18].includes(flags&0xff))throw Error('Mach-O debug section must be file-backed');
    if(length&&![1,12,18].includes(flags&0xff)){
     if(length>BigInt(MAX)||BigInt(offset)<f||BigInt(offset)+length>f+fs)throw Error('Mach-O section file bounds');range(b,offset,Number(length));
    }
    sections.push({name:section,address:address.toString(),size:length.toString(),fileOffset:offset});
   }
   segments.push({name,virtualAddress:vm.toString(),virtualSize:virtualSize.toString(),fileOffset:Number(f),fileSize:Number(fs),executable:Boolean(protection&4),sections});
  }else if(cmd===0x80000028){
   if(main!==null||threadEntry!==null||len!==24)throw Error('Invalid Mach-O entry command');main=b.readBigUInt64LE(p+8);
  }else if(cmd===5){
   // The pinned x86-64 Go linker uses LC_UNIXTHREAD with x86_THREAD_STATE64.
   if(cpu!==0x01000007||main!==null||threadEntry!==null||len!==184||b.readUInt32LE(p+8)!==4||b.readUInt32LE(p+12)!==42)throw Error('Unregistered Mach-O initial thread state');
   threadEntry=b.readBigUInt64LE(p+16+16*8);
  }
  p+=len;
 }
 if(p!==end||(main===null&&threadEntry===null)||(main!==null&&main>BigInt(MAX)))throw Error('Mach-O entry command missing');
 const textSegments=segments.filter(s=>s.name==='__TEXT'&&s.executable&&(main!==null?main<BigInt(s.fileSize):threadEntry>=BigInt(s.virtualAddress)&&threadEntry-BigInt(s.virtualAddress)<BigInt(s.fileSize)));
 if(textSegments.length!==1)throw Error('Mach-O entry outside executable text');
 const selected=textSegments[0],offset=main??(threadEntry-BigInt(selected.virtualAddress)),entryFileOffset=selected.fileOffset+Number(offset);range(b,entryFileOffset,1);
 const entryAddress=BigInt(selected.virtualAddress)+offset;
 const entrySections=selected.sections.filter(s=>entryAddress>=BigInt(s.address)&&entryAddress<BigInt(s.address)+BigInt(s.size));
 if(entrySections.length!==1)throw Error('Mach-O entry outside mapped executable section');
 return {format:'MACH_O_64_EXECUTABLE',machine:cpu===0x01000007?'x86_64':'arm64',bits:64,entryFileOffset,entryVirtualAddress:entryAddress.toString(),entrySegment:selected.name,entrySection:entrySections[0].name,segments};
}
export function inspectCrossPlatformImage(input){
 if(!(input instanceof Uint8Array)||input.byteLength<64||input.byteLength>MAX)throw Error('Image byte budget');
 const b=Buffer.from(input),result=b.readUInt16LE(0)===0x5a4d?pe(b):b.readUInt32LE(0)===0xfeedfacf?mach(b):null;
 if(!result)throw Error('Unregistered executable image format');
 return {...result,artifactSha256:hash(b),executed:false,signatureVerified:false,productionReady:false,deploymentAuthorized:false};
}
