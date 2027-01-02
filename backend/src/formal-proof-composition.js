import {formalDigest,normalizeFormalModel} from './formal-model.js';
import {inspectFormalEvidence} from './formal-evidence.js';
import {analyzeSubmittedDependencies} from './submitted-dependency-impact.js';

const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const matches=(v,p)=>typeof v==='string'&&p.test(v);
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);

function evalTerm(expression,state){
 if(typeof expression==='boolean')return expression;
 if(typeof expression==='string')return state[expression];
 const [operator,a,b]=expression;
 const left=evalTerm(a,state);
 if(operator==='not')return !left;
 const right=evalTerm(b,state);
 if(operator==='and')return left&&right;
 if(operator==='or')return left||right;
 if(operator==='implies')return !left||right;
 if(operator==='equals')return left===right;
 throw Error('Unregistered composition term');
}
function successor(model,state,action){
 return Object.fromEntries(model.variables.map((name,index)=>[name,evalTerm(action.updates[index],state)]));
}
function states(model){
 return Array.from({length:2**model.variables.length},(_,mask)=>
  Object.fromEntries(model.variables.map((name,index)=>[name,Boolean(mask&(1<<index))])));
}
function project(component,state){
 return Object.fromEntries(component.registered.variables.map(name=>[name,state[component.mapping[name]]]));
}

function registeredComposition(input){
 const target=normalizeFormalModel(input.target);
 if(!Array.isArray(input.components)||input.components.length<2||input.components.length>8)throw Error('Bounded proof composition components required');
 const seenIds=new Set(),seenModels=new Set();
 const components=input.components.map(entry=>{
  const registered=normalizeFormalModel(entry.model);
  if(!matches(entry.componentId,id)||seenIds.has(entry.componentId)||seenModels.has(registered.id)||
     registered.revisionSha256!==target.revisionSha256||!entry.mapping||
     Object.keys(entry.mapping).length!==registered.variables.length||
     !registered.variables.every(name=>Object.hasOwn(entry.mapping,name)&&target.variables.includes(entry.mapping[name]))||
     new Set(Object.values(entry.mapping)).size!==registered.variables.length||
     !matches(entry.projectionSha256,sha))throw Error('Invalid scoped composition component');
  seenIds.add(entry.componentId);seenModels.add(registered.id);
  return {...entry,registered,mapping:Object.fromEntries(registered.variables.map(name=>[name,entry.mapping[name]]))};
 }).sort((a,b)=>a.componentId.localeCompare(b.componentId));
 return {target,components};
}

// Conservative simulation check over the complete finite *declared* state
// universe, not just examples or matching requirement names. Stuttering is
// permitted by the registered model semantics. A failed simulation implication
// is not necessarily a reachable implementation counterexample.
export function verifyCompositionAssumptions(input){
 const {target,components}=registeredComposition(input);
 let initialStates=0,guaranteeStates=0,enabledTransitions=0,componentTransitions=0;
 for(const state of states(target)){
  if(evalTerm(target.initial,state)){
   initialStates++;
   for(const c of components)if(!evalTerm(c.registered.initial,project(c,state)))
    return {status:'ASSUMPTION_NOT_DISCHARGED',reason:'INITIAL_PROJECTION',componentId:c.componentId,state};
  }
  if(components.every(c=>evalTerm(c.registered.invariant,project(c,state)))){
   guaranteeStates++;
   if(!evalTerm(target.invariant,state))return {status:'ASSUMPTION_NOT_DISCHARGED',reason:'GOAL_NOT_ENTAILED',state};
  }
  for(const action of target.actions){
   if(!evalTerm(action.when,state))continue;
   enabledTransitions++;
   const next=successor(target,state,action);
   for(const c of components){
    componentTransitions++;
    const before=project(c,state),after=project(c,next);
    if(same(before,after))continue;
    if(!c.registered.actions.some(local=>evalTerm(local.when,before)&&same(successor(c.registered,before,local),after)))
     return {status:'ASSUMPTION_NOT_DISCHARGED',reason:'TRANSITION_PROJECTION',componentId:c.componentId,action:action.id,state,next};
   }
  }
 }
 if(!initialStates||!guaranteeStates)return {status:'ASSUMPTION_NOT_DISCHARGED',reason:'VACUOUS_COMPOSITION'};
 return {status:'DECLARED_ASSUMPTIONS_DISCHARGED',statesChecked:2**target.variables.length,
  initialStates,guaranteeStates,enabledTransitions,componentTransitions};
}

// Operator enrollment: bind actual dependency analysis to the exact target,
// model mapping and intended witness definitions. Each component's signed
// assurance cycle must be this digest, not a caller-supplied claim of closure.
export function prepareFormalComposition(input){
 const {target,components}=registeredComposition(input);
 const source=input.source;
 if(!['submission','hcie'].includes(source?.kind)||!matches(source.tenantId,id)||
    !matches(source.recordId,id)||source.revisionSha256!==target.revisionSha256||
    !matches(input.projectId,id)||input.snapshot?.revisionSha256!==source.revisionSha256)
  throw Error('Exact composition source scope required');
 const analysis=analyzeSubmittedDependencies(structuredClone(input.snapshot));
 const analysisSha256=formalDigest(analysis),paths=new Set(analysis.rows.map(row=>row.path));
 const manifestComponents=components.map(c=>{
  if(!Array.isArray(c.roots)||c.roots.length<1||c.roots.length>32||
     new Set(c.roots).size!==c.roots.length||c.roots.some(path=>!paths.has(path)))
   throw Error('Bounded composition dependency roots required');
  const roots=[...c.roots].sort();
  return {componentId:c.componentId,modelId:c.registered.id,modelSha256:formalDigest(c.registered),
   mapping:c.mapping,projectionSha256:c.projectionSha256,roots,
   manifestSha256:formalDigest({revisionSha256:target.revisionSha256,roots,analysisSha256})};
 });
 let integration;
 if(input.integration!==undefined){
  const candidate=input.integration;
  if(!candidate||Object.keys(candidate).sort().join(',')!=='componentId,projectionSha256,roots'||
     !matches(candidate.componentId,id)||manifestComponents.some(c=>c.componentId===candidate.componentId||c.modelId===target.id)||
     !matches(candidate.projectionSha256,sha)||!Array.isArray(candidate.roots)||candidate.roots.length<1||candidate.roots.length>32||
     new Set(candidate.roots).size!==candidate.roots.length||candidate.roots.some(path=>!paths.has(path))||
     !manifestComponents.every(c=>c.roots.every(root=>candidate.roots.includes(root))))throw Error('Invalid integration witness enrollment');
  const roots=[...candidate.roots].sort();
  integration={componentId:candidate.componentId,modelId:target.id,modelSha256:formalDigest(target),projectionSha256:candidate.projectionSha256,roots,
   manifestSha256:formalDigest({revisionSha256:target.revisionSha256,roots,analysisSha256})};
 }
 const plan={schemaVersion:1,source:{kind:source.kind,tenantId:source.tenantId,recordId:source.recordId,
  revisionSha256:source.revisionSha256},projectId:input.projectId,targetModelSha256:formalDigest(target),
  analysisSha256,dependencyStatus:analysis.status,components:manifestComponents,...(integration?{integration}:{})};
 return {...plan,cycleSha256:formalDigest(plan)};
}

function pending(reason,extra={}){
 return {status:'COMPOSITION_NOT_ASSURED',reason,sourceProved:false,productionReady:false,
  deploymentAuthorized:false,cacheReuseAuthorized:false,...extra};
}

// This is a trusted coordinator operation, not a submitted-client API. The
// source-link store and enrolled authority keys must come from trusted custody.
// No cached verdict is itself authority: every call checks source links,
// pinned manifests, signed proof context, and mathematical obligations anew.
export function assessFormalComposition(input,{links,cycleSha256,enrollments,targetEnrollment}={}){
 const plan=prepareFormalComposition(input);
 if(plan.cycleSha256!==cycleSha256)return pending('COMPOSITION_CYCLE_MISMATCH');
 if(typeof links?.assessVerified!=='function'||typeof links.bindDependencyRoots!=='function'||
    !Array.isArray(enrollments)||enrollments.length!==plan.components.length)
  return pending('TRUSTED_COMPONENT_ENROLLMENT_REQUIRED');
 const discharged=verifyCompositionAssumptions(input);
 if(discharged.status!=='DECLARED_ASSUMPTIONS_DISCHARGED')return pending(discharged.reason,{discharged});
 const byComponent=new Map(enrollments.map(value=>[value?.componentId,value]));
 const byModel=new Map(input.components.map(value=>[value.componentId,value.model]));
 const runIds=new Set(),evidence=[];
 if(byComponent.size!==plan.components.length)return pending('TRUSTED_COMPONENT_ENROLLMENT_REQUIRED');
 for(const component of plan.components){
  const enrollment=byComponent.get(component.componentId),model=byModel.get(component.componentId);
  const scope=enrollment?.scope;
  if(scope?.tenantId!==plan.source.tenantId||
     scope.assurance?.projectId!==plan.projectId||scope.assurance?.componentId!==component.componentId||
     scope.assurance?.cycleSha256!==cycleSha256||runIds.has(scope.runId))
   return pending('COMPONENT_SCOPE_MISMATCH',{componentId:component.componentId});
  runIds.add(scope.runId);
  const checked=inspectFormalEvidence({...enrollment,model});
  if(checked?.status!=='PROVEN_WITHIN_STATED_ASSUMPTIONS'||checked.review!=='INDEPENDENTLY_REPRODUCED')
   return pending('COMPONENT_FIXED_POINT_EVIDENCE_REQUIRED',{componentId:component.componentId});
  const witness=checked.report.implementation;
  if(witness?.status!=='MATCHED_BOUNDED_TRANSITION_WITNESSES'||witness.scope!=='REACHABLE_MODEL_TRANSITIONS_INSPECTED'||
     witness.projectionSha256!==component.projectionSha256||!matches(witness.witnessesSha256,sha)||
     !Number.isSafeInteger(witness.transitionsChecked)||witness.transitionsChecked<1||witness.transitionsChecked>64)
   return pending('COMPONENT_IMPLEMENTATION_WITNESSES_REQUIRED',{componentId:component.componentId});
  const linked=links.assessVerified(model,plan.source,enrollment);
  if(linked.status!=='CURRENT'||linked.formalStatus!==checked.status||linked.evidenceCurrent!==true||
     linked.evidenceSha256!==formalDigest(enrollment.bundle))
   return pending('COMPONENT_SOURCE_LINK_NOT_CURRENT',{componentId:component.componentId});
  let manifest;
  try{manifest=links.bindDependencyRoots(model,plan.source,{snapshot:input.snapshot,roots:component.roots});}
  catch{return pending('COMPONENT_DEPENDENCY_BINDING_MISMATCH',{componentId:component.componentId});}
  if(manifest.manifestSha256!==component.manifestSha256||manifest.analysisSha256!==plan.analysisSha256)
   return pending('COMPONENT_DEPENDENCY_BINDING_MISMATCH',{componentId:component.componentId});
  evidence.push({componentId:component.componentId,modelSha256:component.modelSha256,
   evidenceSha256:linked.evidenceSha256,manifestSha256:manifest.manifestSha256,
   projectionSha256:witness.projectionSha256,witnessesSha256:witness.witnessesSha256});
 }
 let integration;
 if(plan.integration){
  const target=plan.integration,scope=targetEnrollment?.scope;
  if(targetEnrollment?.componentId!==target.componentId||scope?.tenantId!==plan.source.tenantId||
     scope.assurance?.projectId!==plan.projectId||scope.assurance?.componentId!==target.componentId||
     scope.assurance?.cycleSha256!==cycleSha256||runIds.has(scope.runId))return pending('INTEGRATION_SCOPE_MISMATCH');
  const checked=inspectFormalEvidence({...targetEnrollment,model:input.target});
  if(checked?.status!=='PROVEN_WITHIN_STATED_ASSUMPTIONS'||checked.review!=='INDEPENDENTLY_REPRODUCED')
   return pending('INTEGRATION_FIXED_POINT_EVIDENCE_REQUIRED');
  const witness=checked.report.implementation;
  if(witness?.status!=='MATCHED_BOUNDED_TRANSITION_WITNESSES'||witness.scope!=='REACHABLE_MODEL_TRANSITIONS_INSPECTED'||
     witness.projectionSha256!==target.projectionSha256||!matches(witness.witnessesSha256,sha)||
     !Number.isSafeInteger(witness.transitionsChecked)||witness.transitionsChecked<1||witness.transitionsChecked>64)
   return pending('INTEGRATION_IMPLEMENTATION_WITNESSES_REQUIRED');
  const linked=links.assessVerified(input.target,plan.source,targetEnrollment);
  if(linked.status!=='CURRENT'||linked.formalStatus!==checked.status||linked.evidenceCurrent!==true||linked.evidenceSha256!==formalDigest(targetEnrollment.bundle))
   return pending('INTEGRATION_SOURCE_LINK_NOT_CURRENT');
  let manifest;
  try{manifest=links.bindDependencyRoots(input.target,plan.source,{snapshot:input.snapshot,roots:target.roots});}
  catch{return pending('INTEGRATION_DEPENDENCY_BINDING_MISMATCH');}
  if(manifest.manifestSha256!==target.manifestSha256||manifest.analysisSha256!==plan.analysisSha256)return pending('INTEGRATION_DEPENDENCY_BINDING_MISMATCH');
  integration={componentId:target.componentId,modelSha256:target.modelSha256,evidenceSha256:linked.evidenceSha256,
   manifestSha256:manifest.manifestSha256,projectionSha256:witness.projectionSha256,witnessesSha256:witness.witnessesSha256,
   transitionsChecked:witness.transitionsChecked};
 }
 // Source links can be retired while other components are being assessed.
 // Recheck all bindings before returning the snapshot; this is not an atomic
 // deployment authorization or a guarantee that they remain current later.
 for(const component of plan.components){
  const current=links.assessVerified(byModel.get(component.componentId),plan.source,byComponent.get(component.componentId));
  if(current.status!=='CURRENT'||current.evidenceCurrent!==true||current.evidenceSha256!==evidence.find(e=>e.componentId===component.componentId).evidenceSha256)
   return pending('COMPONENT_SOURCE_LINK_NOT_CURRENT',{componentId:component.componentId});
 }
 if(integration){
  const current=links.assessVerified(input.target,plan.source,targetEnrollment);
  if(current.status!=='CURRENT'||current.evidenceCurrent!==true||current.evidenceSha256!==integration.evidenceSha256)
   return pending('INTEGRATION_SOURCE_LINK_NOT_CURRENT');
 }
 return {status:'COMPOSED_DECLARED_MODEL_INVARIANT',cycleSha256,revisionSha256:plan.source.revisionSha256,
  targetModelSha256:plan.targetModelSha256,analysisSha256:plan.analysisSha256,dependencyStatus:plan.dependencyStatus,
  discharged,components:evidence,...(integration?{integration}:{}),sourceProved:false,implementationLinked:integration?'COMPONENT_AND_INTEGRATION_WITNESSES':'COMPONENT_WITNESSES_ONLY',
  productionReady:false,deploymentAuthorized:false,cacheReuseAuthorized:false};
}
