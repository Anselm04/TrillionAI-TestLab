import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFile,realpath,lstat} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {analyzeWebSource} from './web-static-dependencies.js';
const require=createRequire(import.meta.url),htmlParser=require('parse5'),css=require('css-tree');
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,browserComputedStyleVerified:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const allowedTags=new Set(['html','head','title','body','main','section','div','p','span','label','input','button']);
const allowedAttrs=new Set(['id','class','type','for','tabindex','disabled','aria-labelledby']);
const allowedProperties=new Set(['color','background-color','display','opacity','margin','padding','width','height','font-size','font-weight','line-height','border-width','border-style']);
const allowedValues=new Set(['Identifier','Number','Dimension','Percentage','Hash','WhiteSpace']);
const identifier=/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/;
async function identity(name,expected){
 const entry=await realpath(require.resolve(name));
 let root=dirname(entry),pkg;
 for(let i=0;i<6;i++){
  try{const p=JSON.parse(await readFile(join(root,'package.json'),'utf8'));if(p.name===name){pkg=p;break;}}catch{}
  const parent=dirname(root);if(parent===root)break;root=parent;
 }
 if(!pkg||pkg.version!==expected)throw Error('Unenrolled package version');
 const artifacts=[];
 for(const path of [entry,join(root,'package.json')]){
  const s=await lstat(path);if(!s.isFile()||s.size<1||s.size>4*1024*1024)throw Error('Artifact budget');
  artifacts.push({name:path===entry?'entry':'package',sha256:hash(await readFile(path))});
 }
 return {name,version:pkg.version,artifacts};
}
export async function registerWebSemanticToolchain(){
 const body={schemaVersion:1,packages:[await identity('parse5','8.1.1'),await identity('css-tree','3.2.1')]};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const range=(path,startByte,endByte)=>({path,startByte,endByte});
const htmlRange=loc=>range('fixture.html',loc.startOffset,loc.endOffset);
const cssRange=loc=>range('fixture.css',loc.start.offset,loc.end.offset);
function readAttribute(source,loc,name,value){
 const text=source.slice(loc.startOffset,loc.endOffset);
 if(name==='disabled'){
  if(text!=='disabled'&&text!=='disabled=""'&&text!=='disabled="disabled"')throw Error('Unsupported boolean spelling');
  return {range:htmlRange(loc),valueRange:null};
 }
 const m=/^([a-z-]+)="([A-Za-z0-9_ -]*)"$/d.exec(text);
 if(!m||m[1]!==name||m[2]!==value)throw Error('Attribute source mismatch');
 return {range:htmlRange(loc),valueRange:range('fixture.html',loc.startOffset+m.indices[2][0],loc.startOffset+m.indices[2][1])};
}
function documentEvidence(source){
 const errors=[],doc=htmlParser.parse(source,{sourceCodeLocationInfo:true,onParseError(e){errors.push(e);}});
 if(errors.length>32)throw Error('Parse diagnostics budget');
 if(errors.length)return {diagnostics:errors.map(e=>({code:e.code,range:range('fixture.html',e.startOffset,e.endOffset)})),elements:[],attributes:[],idReferences:[]};
 const elements=[],attributes=[],diagnostics=[],ids=new Map(),refs=[];
 function visit(n,parent=null,depth=0){
  if(depth>24||elements.length>128)throw Error('Document budget');
  if(n.nodeName==='#document'||n.nodeName==='#documentType'){for(const child of n.childNodes??[])visit(child,parent,depth+1);return;}
  if(n.nodeName==='#text'){
   if(!/^[A-Za-z0-9 \n.,!?-]*$/.test(n.value))throw Error('Outside bounded text');
   return;
  }
  if(!allowedTags.has(n.tagName)||n.namespaceURI!=='http://www.w3.org/1999/xhtml'||!n.sourceCodeLocation?.startTag||n.attrs.length>7)throw Error('Outside admitted HTML');
  const loc=n.sourceCodeLocation;
  if(n.tagName!=='input'&&!loc.endTag)throw Error('Implicit closing element not supported');
  const element={id:'fixture.html:'+loc.startOffset,tag:n.tagName,parentId:parent?.id??null,range:htmlRange(loc.startTag),attributeIds:[]};
  const attrs=new Map();elements.push(element);
  for(const a of n.attrs){
   if(!allowedAttrs.has(a.name)||a.namespace||!loc.attrs?.[a.name]||attrs.has(a.name))throw Error('Outside attribute');
   const span=readAttribute(source,loc.attrs[a.name],a.name,a.value),record={id:element.id+':'+a.name,elementId:element.id,name:a.name,value:a.value,...span};
   attrs.set(a.name,a.value);element.attributeIds.push(record.id);
   let type,typed;
   const bad=(code)=>diagnostics.push({code,attributeId:record.id,range:record.range});
   switch(a.name){
    case 'id':
      type='unique-id';typed=a.value;
      if(!identifier.test(a.value))bad('invalid-id');else if(ids.has(a.value))bad('duplicate-id');else ids.set(a.value,element);
      break;
    case 'class':
      type='class-token-list';typed=a.value.split(' ');
      if(!typed.length||typed.some(x=>!identifier.test(x))||new Set(typed).size!==typed.length)bad('invalid-class-tokens');
      break;
    case 'tabindex':
      type='bounded-integer';typed=Number(a.value);
      if(!/^-?\d{1,5}$/.test(a.value)||!Number.isSafeInteger(typed)||typed< -1||typed>32767)bad('invalid-tabindex');
      break;
    case 'disabled':
      type='boolean-presence';typed=true;if(!['button','input'].includes(n.tagName))bad('attribute-not-applicable');break;
    case 'type':
      type='enumeration';typed=a.value;
      if(n.tagName==='button'?!['button','submit','reset'].includes(a.value):n.tagName==='input'?!['text','email','number','checkbox','radio','password','search','tel','url'].includes(a.value):true)bad('invalid-type-enum');
      break;
    case 'for':
      type='label-control-idref';typed=[a.value];if(n.tagName!=='label'||!identifier.test(a.value))bad('invalid-label-reference');else refs.push({record,values:typed});break;
    case 'aria-labelledby':
      type='idref-list';typed=a.value.split(' ');
      if(!typed.length||typed.some(x=>!identifier.test(x))||new Set(typed).size!==typed.length)bad('invalid-idref-list');else refs.push({record,values:typed});break;
   }
   attributes.push({...record,type,typedValue:typed});
  }
  for(const child of n.childNodes??[])visit(child,element,depth+1);
 }
 visit(doc);
 if(!elements.some(e=>e.tag==='body')||!elements.some(e=>e.tag==='html'))throw Error('Missing explicit document');
 const idReferences=[];
 for(const {record,values} of refs){
  let off=record.valueRange.startByte;
  for(const name of values){
   const target=ids.get(name),r=range('fixture.html',off,off+name.length);off+=name.length+1;
   if(!target||(record.name==='for'&&!['input','button'].includes(target.tag)))diagnostics.push({code:'unresolved-idref',attributeId:record.id,range:r});
   else idReferences.push({attributeId:record.id,targetElementId:target.id,targetId:name,range:r});
  }
 }
 return {elements,attributes,idReferences,diagnostics};
}
function stylesheetEvidence(source,doc){
 const errors=[],tree=css.parse(source,{positions:true,onParseError(e){errors.push(e);}});
 if(errors.length>32)throw Error('CSS parse budget');
 if(errors.length)return {rules:[],diagnostics:errors.map(e=>({code:'css-syntax-error',range:range('fixture.css',e.offset,e.offset)}))};
 const rules=[],diagnostics=[];
 const elements=new Map(doc.elements.map(e=>[e.id,e])),attrs=new Map(doc.attributes.map(a=>[a.id,a]));
 function matchCompound(group,element){
  const ea=Object.fromEntries(element.attributeIds.map(id=>{const a=attrs.get(id);return [a.name,a.value];}));
  return group.every(t=>t.type==='TypeSelector'?element.tag===t.name:t.type==='IdSelector'?ea.id===t.name:ea.class?.split(' ').includes(t.name));
 }
 function selectorEvidence(s){
  if(s.type!=='Selector')throw Error('Selector node');
  const groups=[[]],relations=[],tokens=[];
  for(const n of s.children){
   if(n.type==='Combinator'){
    if(!groups.at(-1).length||![' ','>'].includes(n.name)||groups.length>=8)throw Error('Outside combinator');
    relations.push(n.name);groups.push([]);continue;
   }
   if(!['TypeSelector','IdSelector','ClassSelector'].includes(n.type)||!identifier.test(n.name)||n.type==='TypeSelector'&&!allowedTags.has(n.name)||groups.at(-1).length>=8)throw Error('Outside selector');
   const r=cssRange(n.loc),prefix=n.type==='IdSelector'?'#':n.type==='ClassSelector'?'.':'';
   if(source.slice(r.startByte,r.endByte)!==prefix+n.name)throw Error('Selector token mismatch');
   const t={type:n.type,name:n.name,range:r};groups.at(-1).push(t);tokens.push(t);
  }
  if(!groups.at(-1).length)throw Error('Empty selector');
  function matches(element,i){
   if(!matchCompound(groups[i],element))return false;if(i===0)return true;
   let p=elements.get(element.parentId);if(relations[i-1]==='>')return Boolean(p&&matches(p,i-1));
   while(p){if(matches(p,i-1))return true;p=elements.get(p.parentId);}return false;
  }
  const matchedElementIds=doc.elements.filter(e=>matches(e,groups.length-1)).map(e=>e.id);
  const referenceTokens=tokens.map(t=>({...t,declaredElementIds:doc.elements.filter(e=>matchCompound([t],e)).map(e=>e.id)}));
  if(!matchedElementIds.length)diagnostics.push({code:'unmatched-closed-selector',range:cssRange(s.loc)});
  return {range:cssRange(s.loc),tokens:referenceTokens,matchedElementIds};
 }
 for(const rule of tree.children){
  if(rule.type!=='Rule'||rule.prelude.type!=='SelectorList'||rule.block.type!=='Block'||rules.length>=32)throw Error('Outside stylesheet rule');
  const selectors=rule.prelude.children.toArray().map(selectorEvidence);
  if(!selectors.length||selectors.length>8)throw Error('Selector budget');
  const declarations=[],names=new Set();
  for(const d of rule.block.children){
   if(d.type!=='Declaration'||d.important||!allowedProperties.has(d.property)||names.has(d.property)||declarations.length>=32)throw Error('Outside declaration');
   names.add(d.property);
   const nodes=d.value.children?.toArray();
   if(!nodes?.length||nodes.length>16||nodes.some(n=>!allowedValues.has(n.type)))throw Error('Outside scalar value');
   const verdict=css.lexer.matchProperty(d.property,d.value),r=cssRange(d.value.loc);
   if(verdict.error){
    if(verdict.error.name!=='SyntaxMatchError')throw Error('Grammar unconfirmed');
    diagnostics.push({code:'invalid-css-property-value',property:d.property,range:r});continue;
   }
   if(verdict.matched?.syntax?.type!=='Property'||verdict.matched.syntax.name!==d.property)throw Error('Native grammar match unavailable');
   const valueTypes=[];
   for(const n of nodes.filter(n=>n.type!=='WhiteSpace')){
    const trace=verdict.getTrace(n);
    if(!Array.isArray(trace)||!trace.some(x=>x.type==='Property'&&x.name===d.property))throw Error('Unconfirmed native grammar trace');
    valueTypes.push({range:cssRange(n.loc),tokenType:n.type,grammar:trace.map(x=>({type:x.type,name:x.name??null}))});
   }
   declarations.push({property:d.property,valueRange:r,declarationRange:cssRange(d.loc),nativeGrammarMatched:true,valueTypes});
  }
  if(!declarations.length&&!diagnostics.length)throw Error('Empty declaration');
  rules.push({range:cssRange(rule.loc),selectors,declarations});
 }
 if(!rules.length)throw Error('Empty stylesheet');
 return {rules,diagnostics};
}
export async function observeClosedWebSemantics(input={}){
 if(!input||Object.keys(input).some(k=>!['html','css','htmlSha256','cssSha256','revisionSha256','expectedToolchainSha256'].includes(k))||
    typeof input.html!=='string'||typeof input.css!=='string'||!input.html.length||!input.css.length||input.html.length>8192||input.css.length>4096||
    !/^([\x0a\x20-\x7e])*$/.test(input.html)||!/^([\x0a\x20-\x7e])*$/.test(input.css)||input.htmlSha256!==hash(input.html)||input.cssSha256!==hash(input.css)||
    typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {html,css:style,htmlSha256,cssSha256,revisionSha256,expectedToolchainSha256}=input;
 let tool;try{tool=await registerWebSemanticToolchain();}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={htmlSha256,cssSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('static-web-idref-selector-and-property-grammar-v1')};
 try{
  // Reuse existing structural/dependency admission. Cross-file binding and
  // positive grammar type evidence are independent, additive observations.
  const h=analyzeWebSource('fixture.html',html),c=analyzeWebSource('fixture.css',style);
  if(h.status==='LIMIT'||c.status==='LIMIT'||h.references.length||c.references.length)return blocked('OUTSIDE_CLOSED_WEB_SCOPE');
  const document=documentEvidence(html);if(document.diagnostics.some(d=>!d.attributeId))return {status:'SEMANTIC_DIAGNOSTICS',scope,diagnostics:document.diagnostics,...flags};
  const stylesheet=stylesheetEvidence(style,document);
  if(document.diagnostics.length+stylesheet.diagnostics.length>64)return blocked('DIAGNOSTIC_BUDGET');
  if((await registerWebSemanticToolchain()).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation={document:{elements:document.elements,attributes:document.attributes,idReferences:document.idReferences},stylesheet:{rules:stylesheet.rules}};
  const diagnostics=[...document.diagnostics,...stylesheet.diagnostics];
  return {status:diagnostics.length?'SEMANTIC_DIAGNOSTICS':'BINDINGS_AND_TYPED_VALUES_OBSERVED',scope,observation,diagnostics,observationSha256:hash(JSON.stringify({observation,diagnostics})),...flags,limitations:['Actual parse5 explicit DOM source coordinates and css-tree native property grammar; bounded selector matches and HTML typed attribute/IDRef bindings are static','No browser computed style, cascade, layout, scripting, external resources or universal HTML/CSS typing proof']};
 }catch{return blocked('SOURCE_OR_OBSERVATION_UNCONFIRMED');}
}
