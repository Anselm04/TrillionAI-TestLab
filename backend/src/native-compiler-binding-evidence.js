// Decode the bounded GCC original-tree dump for registered scalar fixtures.
// Tree IDs are deliberately local to each function; declarations are identified
// by source line and compiler-resolved signature, not by transient tree IDs.
export function decodeNativeBindingDump(bytes, filename) {
 if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>1024*1024||!/^fixture\.(c|cpp)$/.test(filename))throw Error('Invalid compiler tree');
 const text=bytes.toString('utf8');
 if(text.includes('\uFFFD')||text.includes('\0'))throw Error('Invalid compiler tree encoding');
 const sections=text.split(/^;; Function /m);
 if(sections.shift().trim()||!sections.length||sections.length>16)throw Error('Invalid function inventory');
 const functions=[],calls=[],declarations=[];
 for(const section of sections){
  const lines=section.split('\n'),header=lines.shift();
  if(!header.endsWith(' (null)'))throw Error('Unrecognized compiler function header');
  const nodes=new Map();let current;
  for(const line of lines){
   if(!line.trim()||line.startsWith(';; enabled by '))continue;
   const found=/^@(\d+)\s+([a-z_]+)\s*(.*)$/.exec(line);
   if(found){
    if(nodes.has(found[1])||nodes.size>=8192)throw Error('Invalid compiler node inventory');
    current={kind:found[2],fields:found[3]};nodes.set(found[1],current);
   }else if(/^\s+\S/.test(line)&&current)current.fields+=' '+line.trim();
   else throw Error('Unrecognized compiler tree record');
  }
  const field=(n,key)=>{const match=new RegExp('(?:^|\\s)'+key+'\\s*:\\s*@([0-9]+)(?=\\s|$)').exec(n?.fields??'');return match?.[1];};
  const node=id=>{if(!nodes.has(id))throw Error('Unresolved compiler reference');return nodes.get(id);};
  const location=n=>{
   const match=/(?:^|\s)srcp:\s+([^\s:]+):(\d+)(?=\s|$)/.exec(n.fields);
   if(match?.[1]!==filename)return null;
   const line=Number(match[2]);if(!Number.isSafeInteger(line)||line<1||line>128)throw Error('Invalid compiler source line');
   return line;
  };
  const identifier=id=>{
   const n=node(id);
   const match=/(?:^|\s)strg:\s+(.+?)\s+lngt:\s*(\d+)(?=\s|$)/.exec(n.fields);
   if(n.kind!=='identifier_node'||!match||Buffer.byteLength(match[1])!==Number(match[2]))throw Error('Invalid compiler identifier');
   return match[1];
  };
  const scalar=id=>{
   const n=node(id);if(!['integer_type','boolean_type','void_type','real_type'].includes(n.kind))throw Error('Unsupported compiler type');
   const named=node(field(n,'name'));if(named.kind!=='type_decl')throw Error('Unknown scalar type');
   const name=identifier(field(named,'name'));if(!/^(?:[A-Za-z]+ ?){1,4}$/.test(name))throw Error('Unrecognized scalar type');
   return name;
  };
  const signature=id=>{
   const n=node(id);if(n.kind!=='function_decl')throw Error('Unknown direct call target');
   const type=node(field(n,'type'));if(type.kind!=='function_type')throw Error('Unsupported function type');
   const args=[];let list=field(type,'prms');const seen=new Set();
   while(list){
    if(seen.has(list)||seen.size>=16)throw Error('Invalid compiler parameter chain');seen.add(list);
    const entry=node(list);if(entry.kind!=='tree_list')throw Error('Invalid compiler parameter entry');
    const value=scalar(field(entry,'valu'));list=field(entry,'chan');
    if(value==='void'){if(list)throw Error('Invalid void parameter');break;}
    args.push(value);
   }
   const line=location(n);if(line===null)throw Error('Unregistered declaration location');
   return {name:identifier(field(n,'name')),line,returns:scalar(field(type,'retn')),parameters:args};
  };
  const owners=[...nodes].filter(([,n])=>n.kind==='function_decl'&&location(n)!==null).map(([id])=>[id,signature(id)])
   .filter(([,fn])=>header===fn.name+' (null)'||header===fn.returns+' '+fn.name+'('+fn.parameters.join(', ')+') (null)');
  if(owners.length!==1)throw Error('Ambiguous compiler function owner');
  const [ownerId,owner]=owners[0];functions.push(owner);
  for(const [,n] of nodes){
   if(['parm_decl','var_decl'].includes(n.kind)&&field(n,'scpe')===ownerId&&location(n)!==null){
    declarations.push({functionLine:owner.line,kind:n.kind==='parm_decl'?'parameter':'local',name:identifier(field(n,'name')),line:location(n),type:scalar(field(n,'type'))});
   }
   if(n.kind==='call_expr'){
    const address=node(field(n,'fn'));if(address.kind!=='addr_expr')throw Error('Indirect calls unsupported');
    calls.push({caller:owner,target:signature(field(address,'op 0')),resultType:scalar(field(n,'type'))});
   }
  }
 }
 if(new Set(functions.map(f=>f.line)).size!==functions.length)throw Error('Ambiguous source declaration');
 const ordered=(a,b)=>a.line-b.line||a.name.localeCompare(b.name)||a.kind?.localeCompare(b.kind)||0;
 return {functions:functions.sort(ordered),declarations:declarations.sort((a,b)=>a.functionLine-b.functionLine||ordered(a,b)),calls:calls.sort((a,b)=>a.caller.line-b.caller.line||a.target.line-b.target.line)};
}
