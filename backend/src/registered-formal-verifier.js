import {createFormalVerifier} from './formal-verification.js';
import {createTlcFormalVerifier} from './tlc-formal-verification.js';

export function createRegisteredFormalVerifier(solver) {
  switch (solver?.kind) {
    case undefined:
    case 'z3':
      return createFormalVerifier(solver);
    case 'tlc':
      return createTlcFormalVerifier(solver);
    default:
      throw Error('Unknown registered formal verifier');
  }
}
