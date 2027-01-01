import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {createSemanticEvidenceBundle,verifySemanticEvidenceBundle} from './semantic-evidence.js';
import {reviewSemanticSources} from './semantic-source-review.js';

const digest=value=>createHash('sha256').update(value).digest('hex');
const hash=value=>digest(JSON.stringify(value));
const identifier=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/.test(value);

// The caller enrolls the replay adapter, reviewer and expected scope outside
// the submitting process. This verifier never selects a tool from the report.
// A second execution with the same parser checks reproducibility. It cannot
// prove the parser's correctness or attest to separation of service accounts.
export function createPythonSemanticReplay({
 bundle,expected,sourceBytes,store,replay,originalReportId,reviewerId,checkCapacity
}={}){
 if(!Buffer.isBuffer(sourceBytes)||sourceBytes.length>8*1024*1024||
    typeof replay!=='function'||typeof checkCapacity!=='function'||typeof store?.root!=='function'||
    !identifier(originalReportId)||!identifier(reviewerId))throw Error('Invalid Python replay enrollment');
 const bytes=Buffer.from(sourceBytes);
 const context=structuredClone(expected);
 const sealed=structuredClone(bundle);
 if(!verifySemanticEvidenceBundle(sealed)||sealed.schemaVersion!==2||sealed.sourceFiles.length!==1||
    sealed.inventoryEntries.length!==1||sealed.sourceFiles[0].language!=='python'||
    sealed.sourceFiles[0].parseStatus!=='PARSED'||!sealed.completedCapabilities.includes('AST')||
    sealed.sourceFiles[0].sourceSha256!==digest(bytes)||sealed.sourceFiles[0].bytes!==bytes.length||
    ['tenantId','runId','revisionSha256','policySha256','inventoryDigest','bundleSha256']
     .some(key=>sealed[key]!==context?.[key]))throw Error('Invalid Python replay scope');
 const {revisionSha256}=context;
 const {path,sourceSha256,toolchain,languageVersion}=sealed.sourceFiles[0];
 const reviewerDefinitionSha256=hash(['python-semantic-replay-v1',reviewerId,toolchain,context.policySha256]);
 return async function verifyParserEvidence({scope,parserEvidence,parserEvidenceSha256,signal}={}){
  const reject={accepted:false};
  try{
   const candidate=structuredClone(parserEvidence);
   if(signal?.aborted||scope?.revisionSha256!==revisionSha256||scope.sourcePath!==path||
      scope.sourceSha256!==sourceSha256||scope.parserEvidenceSha256!==parserEvidenceSha256||
      hash(candidate)!==parserEvidenceSha256||candidate.schemaVersion!==1||candidate.language!=='python'||
      candidate.sourcePath!==path||candidate.sourceSha256!==sourceSha256||candidate.revisionSha256!==revisionSha256||
      candidate.languageVersion!==languageVersion||candidate.analyzerSha256!==toolchain.analyzerSha256||
      candidate.runtimeSha256!==toolchain.runtimeSha256||candidate.grammarSha256!==toolchain.grammarSha256||
      !Array.isArray(candidate.topLevelNodes)||await checkCapacity()!==true||signal?.aborted)return reject;
   const result=await replay({path,sourceBytes:Buffer.from(bytes),revisionSha256,signal});
   if(signal?.aborted||result?.parseStatus!=='PARSED'||result.coverage?.truncated!==false||
      !identifier(result.executionReportId)||result.executionReportId===originalReportId||
      !isDeepStrictEqual(candidate,result.parserEvidence)||
      !['symbols','references','dependencies','completedCapabilities'].every(key=>Array.isArray(result[key])))return reject;
   const repeated=createSemanticEvidenceBundle({
    schemaVersion:2,tenantId:context.tenantId,runId:context.runId,revisionSha256,
    policySha256:context.policySha256,inventoryDigest:context.inventoryDigest,
    inventoryEntries:sealed.inventoryEntries,sourceFiles:[result.sourceFile],symbols:result.symbols,
    references:result.references,dependencies:result.dependencies,completedCapabilities:result.completedCapabilities
   });
   if(repeated.bundleSha256!==context.bundleSha256)return reject;
   const review=await reviewSemanticSources({bundle:repeated,store,expected:context,signal,checkCapacity});
   if(signal?.aborted||review.status!=='SOURCE_RANGES_VERIFIED'||review.bundleSha256!==context.bundleSha256||
      review.verifiedFiles!==1||review.verifiedBytes!==bytes.length||
      review.verifiedSymbols!==sealed.symbols.length||review.verifiedReferences!==sealed.references.length||
      hash(parserEvidence)!==parserEvidenceSha256)return reject;
   return {accepted:true,parserEvidenceSha256,reviewerId,reviewerDefinitionSha256,
    replayReportId:result.executionReportId,sourceReview:review};
  }catch{return reject;}
 };
}
