import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {analyzeConfigurationSource} from './configuration-frontends.js';
const require=createRequire(import.meta.url);
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const fieldName=/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
const scalarKinds=new Set(['string','integer','number','boolean','null']);
function canonicalSchema(input){
 let nodes=0;
 const active=new Set();
 function inspect(schema,depth){
  if(!schema||typeof schema!=='object'||Array.isArray(schema)||Object.getPrototypeOf(schema)!==Object.prototype||active.has(schema)||++nodes>256||depth>16)throw Error('Invalid bounded YAML schema');
  active.add(schema);
  const kind=schema.kind;let result;const keysAllowed=keys=>Object.keys(schema).every(k=>keys.includes(k));
  if(kind==='mapping'){
   if(!keysAllowed(['kind','properties','required'])||!schema.properties||Array.isArray(schema.properties)||Object.getPrototypeOf(schema.properties)!==Object.prototype)throw Error('Invalid mapping schema');
   const fields=Object.keys(schema.properties).sort();
   if(fields.length>128||fields.some(k=>!fieldName.test(k)||['__proto__','constructor','prototype'].includes(k)))throw Error('Invalid schema field');
   const required=schema.required??[];
   if(!Array.isArray(required)||new Set(required).size!==required.length||required.some(k=>!fields.includes(k)))throw Error('Invalid required field');
   result={kind,properties:Object.fromEntries(fields.map(k=>[k,inspect(schema.properties[k],depth+1)])),required:[...required].sort()};
  }else if(kind==='sequence'){
   if(!keysAllowed(['kind','items','maxItems'])||!Number.isSafeInteger(schema.maxItems)||schema.maxItems<0||schema.maxItems>128)throw Error('Invalid sequence schema');
   result={kind,maxItems:schema.maxItems,items:inspect(schema.items,depth+1)};
  }else if(scalarKinds.has(kind)){
   if(!keysAllowed(kind==='string'?['kind','maxLength','enum']:['kind'])||kind==='string'&&(!Number.isSafeInteger(schema.maxLength)||schema.maxLength<0||schema.maxLength>4096))throw Error('Invalid scalar schema');
   result={kind};
   if(kind==='string'){
    result.maxLength=schema.maxLength;
    if(schema.enum!==undefined){
     if(!Array.isArray(schema.enum)||!schema.enum.length||schema.enum.length>128||new Set(schema.enum).size!==schema.enum.length||
        schema.enum.some(v=>typeof v!=='string'||!v.isWellFormed()||v.length>schema.maxLength))throw Error('Invalid enumerated field');
     result.enum=[...schema.enum].sort();
    }
   }
  }else throw Error('Unregistered YAML schema type');
  active.delete(schema);return result;
 }
 return inspect(input,0);
}
/** Bound an explicit YAML 1.2 document to an enrolled closed schema without
 * materializing aliases, arbitrary tags, external references or raw values.
 * A declaration type check is not config application or runtime authorization.
 */
export function validateYamlAgainstDeclaredSchema({source,path,schema,revisionSha256}={}){
 if(typeof revisionSha256!=='string'||!sha.test(revisionSha256))throw Error('YAML revision required');
 const canonical=canonicalSchema(schema);
 const parsed=analyzeConfigurationSource('yaml',source,path);
 const base={schemaVersion:1,language:'yaml',scope:'DECLARED_CLOSED_CONFIGURATION_SCHEMA',sourcePath:path,revisionSha256,sourceSha256:parsed.sourceSha256,
  schemaSha256:digest(JSON.stringify(canonical)),executed:false,productionReady:false,deploymentAuthorized:false};
 if(parsed.status!=='ANALYZED')return {...base,status:'SOURCE_NOT_ANALYZED',bindings:[],diagnostics:parsed.diagnostics};
 const yaml=require('yaml'),docs=yaml.parseAllDocuments(source,{version:'1.2',schema:'core',uniqueKeys:true,merge:false});
 if(docs.length!==1)return {...base,status:'UNSUPPORTED',bindings:[],diagnostics:[{code:'SINGLE_DOCUMENT_REQUIRED',startByte:0,endByte:0}]};
 const diagnostics=[],bindings=[];
 let visited=0;
 const span=node=>{const [start,end]=node?.range??[0,0];return {startByte:Buffer.byteLength(source.slice(0,start)),endByte:Buffer.byteLength(source.slice(0,end))};};
 const issue=(code,field,node)=>diagnostics.push({code,field,...span(node)});
 function bind(node,expected,field,depth){
  if(++visited>1024||depth>48){issue('ANALYSIS_BUDGET',field,node);return;}
  if(yaml.isAlias(node)){issue('ALIAS_EXPANSION_NOT_SUPPORTED',field,node);return;}
  if(node?.tag){issue('EXPLICIT_TAG_NOT_SUPPORTED',field,node);return;}
  if(expected.kind==='mapping'){
   if(!yaml.isMap(node)){issue('TYPE_MISMATCH',field,node);return;}
   const seen=new Set();
   for(const pair of node.items){
    if(!yaml.isScalar(pair.key)||typeof pair.key.value!=='string'||!fieldName.test(pair.key.value)){issue('UNSUPPORTED_KEY',field,pair.key);continue;}
    const name=pair.key.value,next=field+'/'+name;
    if(!Object.hasOwn(expected.properties,name)){issue('UNKNOWN_FIELD',next,pair.key);continue;}
    if(seen.has(name)){issue('DUPLICATE_FIELD',next,pair.key);continue;}
    seen.add(name);
    bindings.push({field:next,role:'SCHEMA_FIELD',kind:expected.properties[name].kind,...span(pair.key)});
    bind(pair.value,expected.properties[name],next,depth+1);
   }
   for(const name of expected.required)if(!seen.has(name))issue('MISSING_REQUIRED_FIELD',field+'/'+name,node);
   return;
  }
  if(expected.kind==='sequence'){
   if(!yaml.isSeq(node)){issue('TYPE_MISMATCH',field,node);return;}
   if(node.items.length>expected.maxItems){issue('SEQUENCE_LIMIT',field,node);return;}
   node.items.forEach((item,index)=>bind(item,expected.items,field+'/'+index,depth+1));return;
  }
  if(!yaml.isScalar(node)){issue('TYPE_MISMATCH',field,node);return;}
  const value=node.value;
  const valid=expected.kind==='integer'?Number.isSafeInteger(value):expected.kind==='number'?typeof value==='number'&&Number.isFinite(value):
    expected.kind==='null'?value===null:typeof value===expected.kind;
  if(!valid){issue('TYPE_MISMATCH',field,node);return;}
  if(expected.kind==='string'&&(value.length>expected.maxLength||expected.enum&&!expected.enum.includes(value))){issue('STRING_CONSTRAINT',field,node);return;}
  bindings.push({field,role:'VALUE_TYPE',kind:expected.kind,...span(node)});
 }
 bind(docs[0].contents,canonical,'$',0);
 return {...base,status:diagnostics.length?'INVALID_CONFIGURATION':'VALIDATED',bindings:diagnostics.length?[]:bindings,
  diagnostics:diagnostics.slice(0,32),diagnosticsTruncated:diagnostics.length>32,
  limitations:['Closed declared configuration type checks only','No alias expansion, configuration application, external schemas or production authorization']};
}
