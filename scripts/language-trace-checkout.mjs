import {execFileSync} from 'node:child_process';

// Report exactly what Git attests about the checkout. A dirty or untracked
// source tree may be useful for engineering but is not the recorded commit.
export function languageTraceCheckout(cwd) {
  const git=args=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
  const sourceRevision=git(['rev-parse','HEAD']);
  const committedTreeId=git(['rev-parse','HEAD^{tree}']);
  if(!/^[a-f0-9]{40,64}$/.test(sourceRevision)||!/^[a-f0-9]{40,64}$/.test(committedTreeId))throw Error('Unknown source revision');
  const trackedChanges=git(['status','--porcelain','--untracked-files=no'])!=='';
  const workingTreeChanges=git(['status','--porcelain','--untracked-files=normal'])!=='';
  return {sourceRevision,committedTreeId,trackedChanges,workingTreeChanges,
    checkoutState:workingTreeChanges?'DIRTY_OR_UNTRACKED':'CLEAN_CHECKOUT',
    qualificationInferred:false};
}
