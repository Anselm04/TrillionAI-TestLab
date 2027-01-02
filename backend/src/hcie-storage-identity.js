import {lstatSync,realpathSync} from 'node:fs';
import {resolve} from 'node:path';
// Internal operator-protected storage identity. This detects aliasing,
// replacement and hard-link reuse at the observed path; it is not an
// openat2 isolation primitive or proof of physical host separation.
export function observeHcieStorageIdentity(path,kind='file'){
 const absolute=resolve(path),real=realpathSync(absolute),s=lstatSync(real,{bigint:true});
 if(kind==='file'?!s.isFile():!s.isDirectory())throw Error('HCIE storage identity type mismatch');
 return {path:real,device:String(s.dev),inode:String(s.ino),links:String(s.nlink),kind};
}
export function bindHcieStorageIdentity(path,kind='file'){
 const first=observeHcieStorageIdentity(path,kind);
 return ()=>{
  const current=observeHcieStorageIdentity(path,kind);
  if(first.path!==current.path||first.device!==current.device||first.inode!==current.inode||
     (kind==='file'&&current.links!=='1'))throw Error('HCIE backing storage identity changed or aliased');
  return current;
 };
}
