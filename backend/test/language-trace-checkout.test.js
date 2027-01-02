import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {languageTraceCheckout} from '../../scripts/language-trace-checkout.mjs';
test('language trace checkout preserves committed identity and refuses to imply qualification for untracked source',async t=>{
 const cwd=await mkdtemp(join(tmpdir(),'testlab-trace-checkout-'));t.after(()=>rm(cwd,{recursive:true,force:true}));
 const git=(args)=>execFileSync('git',args,{cwd,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
 git(['init','--quiet']);git(['config','user.email','fixture@example.invalid']);git(['config','user.name','TestLab fixture']);
 await writeFile(join(cwd,'source.js'),'export const x=1;');await writeFile(join(cwd,'.gitignore'),'ignored/\n');git(['add','.']);git(['commit','-qm','fixture']);
 const clean=languageTraceCheckout(cwd);assert.equal(clean.checkoutState,'CLEAN_CHECKOUT');assert.equal(clean.qualificationInferred,false);
 assert.equal(clean.committedTreeId,git(['rev-parse','HEAD^{tree}']));
 await writeFile(join(cwd,'new-source.js'),'export const y=2;');
 const untracked=languageTraceCheckout(cwd);assert.equal(untracked.sourceRevision,clean.sourceRevision);assert.equal(untracked.trackedChanges,false);assert.equal(untracked.workingTreeChanges,true);assert.equal(untracked.checkoutState,'DIRTY_OR_UNTRACKED');
 await writeFile(join(cwd,'source.js'),'export const x=3;');const changed=languageTraceCheckout(cwd);assert.equal(changed.trackedChanges,true);assert.equal(changed.qualificationInferred,false);
});
