// Initial-console devices must exist before /init can mount devtmpfs. Emit
// newc records without requiring privileged mknod on the build host. The main
// filesystem archive and its trailer are appended by build-node-guest.sh.
function entry(name,mode,major,minor,inode){
 const filename=Buffer.from(name+'\0');
 const fields=[inode,mode,0,0,1,0,0,0,0,major,minor,filename.length,0];
 const header=Buffer.from('070701'+fields.map(n=>n.toString(16).padStart(8,'0')).join(''));
 return Buffer.concat([header,filename,Buffer.alloc((4-(header.length+filename.length)%4)%4)]);
}
process.stdout.write(Buffer.concat([
 entry('dev',0o40755,0,0,0x7f000001),
 entry('dev/console',0o20600,5,1,0x7f000002),
 entry('dev/null',0o20666,1,3,0x7f000003),
]));
