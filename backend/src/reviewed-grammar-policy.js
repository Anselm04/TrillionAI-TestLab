import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {open} from 'node:fs/promises';
import {join} from 'node:path';
import {createReviewedNativeGrammarEvidence} from './reviewed-native-grammar-evidence.js';

const sha256 = /^[a-f0-9]{64}$/;
const failure = 'Reviewed grammar evidence does not match inventory';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

// The trusted resolver returns a stored observation and its original request.
// Null explicitly selects byte partitioning for an unenrolled file.
export function createReviewedGrammarPolicy({policySha256, lookup, store, tenantId, revisionSha256} = {}) {
  if (!sha256.test(policySha256 ?? '') || !sha256.test(revisionSha256 ?? '') ||
      typeof lookup !== 'function' || typeof store?.root !== 'function') {
    throw Error('Invalid reviewed grammar policy');
  }
  return {
    policySha256: digest(JSON.stringify(['hcie-reviewed-native-grammar-v1', policySha256])),
    async resolve({entry, revisionSha256: revision, signal, checkCapacity}) {
      if (revision !== revisionSha256) throw Error(failure);
      const guard = async () => {
        if (signal?.aborted || await checkCapacity() !== true || signal?.aborted) {
          throw Error('GRAMMAR_CHUNKING_PAUSED');
        }
      };
      await guard();
      const enrolled = await lookup(Object.freeze({tenantId, revisionSha256, entry}), signal);
      await guard();
      if (enrolled === null) return null;
      const {runtime, observation, expected} = enrolled ?? {};
      if (expected?.revisionSha256 !== revisionSha256 || !sha256.test(entry.sha256 ?? '') ||
          !Number.isSafeInteger(entry.bytes) || entry.bytes < 1 || entry.bytes > 65536) {
        throw Error(failure);
      }
      const file = await open(join(await store.root(), entry.sha256),
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const source = Buffer.alloc(entry.bytes);
      try {
        const before = await file.stat({bigint: true});
        if (!before.isFile() || before.size !== BigInt(source.length)) throw Error(failure);
        let offset = 0;
        while (offset < source.length) {
          await guard();
          const {bytesRead} = await file.read(source, offset, source.length - offset, offset);
          if (bytesRead === 0) throw Error(failure);
          offset += bytesRead;
        }
        const after = await file.stat({bigint: true});
        if (before.size !== after.size || before.mtimeNs !== after.mtimeNs ||
            before.ctimeNs !== after.ctimeNs || digest(source) !== entry.sha256) throw Error(failure);
      } finally {
        await file.close();
      }
      await guard();
      const verified = await createReviewedNativeGrammarEvidence({runtime, observation, expected, source, signal});
      if (verified.parserEvidence.sourcePath !== entry.path) throw Error(failure);
      return verified;
    },
  };
}
