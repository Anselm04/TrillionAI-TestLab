import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerWebSemanticToolchain,observeClosedWebSemantics} from '../src/web-closed-semantic-bindings.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const html='<!doctype html><html><head><title>Demo</title></head><body><main id="panel"><label for="field">Name</label><input id="field" type="text"><button id="save" class="primary" type="button" tabindex="0" aria-labelledby="caption"><span id="caption">Save</span></button></main></body></html>';
const style='main > button.primary { width: 120px; color: #fff; } #save { opacity: 1; } input { display: block; }';
const req=(html,css,pin)=>({html,css,htmlSha256:hash(html),cssSha256:hash(css),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual parse5 identity/typed attributes and CSS-tree positive grammar and compound selector binding',async()=>{
 const pin=await registerWebSemanticToolchain(),r=await observeClosedWebSemantics(req(html,style,pin));
 assert.equal(r.status,'BINDINGS_AND_TYPED_VALUES_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);assert.equal(r.browserComputedStyleVerified,false);
 const obs=r.observation,attrs=obs.document.attributes,refs=obs.document.idReferences;
 const button=obs.document.elements.find(x=>x.tag==='button'),input=obs.document.elements.find(x=>x.tag==='input');
 assert.equal(attrs.find(x=>x.elementId===button.id&&x.name==='tabindex').typedValue,0);
 assert.equal(refs.find(x=>x.targetId==='field').targetElementId,input.id);
 assert.equal(refs.find(x=>x.targetId==='caption').targetElementId,obs.document.elements.find(x=>x.tag==='span').id);
 assert.deepEqual(obs.stylesheet.rules[0].selectors[0].matchedElementIds,[button.id]);
 assert.deepEqual(obs.stylesheet.rules[1].selectors[0].matchedElementIds,[button.id]);
 assert.deepEqual(obs.stylesheet.rules[2].selectors[0].matchedElementIds,[input.id]);
 const width=obs.stylesheet.rules[0].declarations.find(x=>x.property==='width');
 assert.equal(width.nativeGrammarMatched,true);assert.equal(style.slice(width.valueRange.startByte,width.valueRange.endByte),'120px');
 assert.ok(width.valueTypes[0].grammar.some(x=>x.type==='Type'&&x.name==='length'));
 assert.deepEqual(await observeClosedWebSemantics(req(html,style,pin)),r);
});
test('native CSS invalid property grammar and static invalid attribute/domain/IDRef are explicit diagnostics',async()=>{
 const pin=await registerWebSemanticToolchain(),bad=html.replace('for="field"','for="missing"').replace('tabindex="0"','tabindex="bad"').replace('type="button"','type="unknown"');
 const r=await observeClosedWebSemantics(req(bad,style.replace('120px','red'),pin));
 assert.equal(r.status,'SEMANTIC_DIAGNOSTICS',JSON.stringify(r));
 for(const code of ['unresolved-idref','invalid-tabindex','invalid-type-enum','invalid-css-property-value'])assert.ok(r.diagnostics.some(d=>d.code===code),code);
 const missing=await observeClosedWebSemantics(req(html,style.replace('#save','#absent'),pin));
 assert.ok(missing.diagnostics.some(d=>d.code==='unmatched-closed-selector'));
});
test('external resources, script, pseudo-class and arbitrary URL values fail closed',async()=>{
 const pin=await registerWebSemanticToolchain();
 for(const [h,c] of [[html.replace('</body>','<script>evil()</script></body>'),style],[html,style+' @import "remote.css";'],[html,style.replace('button.primary','button:hover')],[html,style.replace('120px','url(remote)')]]){
  assert.equal((await observeClosedWebSemantics(req(h,c,pin))).status,'BLOCKED');
 }
});


test('static HTML/CSS semantic observation advances scoped type and binding coverage only',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-web-static-semantic-bindings');
  assert.equal(Boolean(e),['html','css'].includes(l.id)&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
