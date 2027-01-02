import {test} from 'node:test';
import assert from 'node:assert/strict';
import {languageReferenceCorpusSha256,languageReferenceCorpusIds,lookupLanguageReferenceCorpus} from '../src/language-reference-corpus.js';
import {planLanguageVerificationStrategy} from '../src/language-verification-strategy.js';
test('versioned official rule cards retrieve only an exact scope and corpus digest, with no execution authority',()=>{
 assert.equal(languageReferenceCorpusIds.length,47);const input={languageId:'protobuf',edition:'proto3-wire-reference-2027-01-02',expectedCorpusSha256:languageReferenceCorpusSha256};
 const result=lookupLanguageReferenceCorpus(input);assert.equal(result.status,'REFERENCE_CARDS_MATCHED');assert.equal(result.cards.length,2);assert.equal(result.referenceOnly,true);assert.equal(result.sourceProved,false);
 for(const card of result.cards){assert.match(card.uri,/^https:\/\/protobuf.dev\//);assert.match(card.cardSha256,/^[a-f0-9]{64}$/);assert.equal(card.observedOn,'2027-01-02');}
 result.cards[0].rule='tampered';assert.notEqual(lookupLanguageReferenceCorpus(input).cards[0].rule,'tampered');
 for(const changed of [{edition:'latest'},{languageId:'foreign'},{expectedCorpusSha256:'a'.repeat(64)},{requirementIds:['LANG-50']},{uri:'https://example.invalid/'}])assert.equal(lookupLanguageReferenceCorpus({...input,...changed}).status,'BLOCKED');
 const selected=lookupLanguageReferenceCorpus({...input,requirementIds:['LANG-07']});assert.equal(selected.cards.length,1);
 const strategy=planLanguageVerificationStrategy({languageId:'protobuf',goal:'SEMANTIC',revisionSha256:'a'.repeat(64),referenceEdition:input.edition,referenceCorpusSha256:input.expectedCorpusSha256});
 assert.equal(strategy.referenceKnowledge.status,'REFERENCE_CARDS_MATCHED');assert.equal(strategy.customerExecutionAuthorized,false);assert.equal(strategy.productionReady,false);
 const stale=planLanguageVerificationStrategy({languageId:'protobuf',goal:'SEMANTIC',revisionSha256:'a'.repeat(64),referenceEdition:input.edition,referenceCorpusSha256:'b'.repeat(64)});
 assert.equal(stale.referenceKnowledge.status,'BLOCKED');assert.equal(stale.executed,false);
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('reference knowledge is scoped to the 47 enrolled language families only',()=>{
 for(const l of languageRequirementTrace().languages){const row=l.requirements.find(r=>r.id==='LANG-15'),enrolled=row.evidence.some(e=>e.profileId==='registered-versioned-reference-cards');assert.equal(enrolled,languageReferenceCorpusIds.includes(l.id));if(enrolled)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
