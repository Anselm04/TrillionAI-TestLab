import {createFormalVerifier} from './formal-verification.js';
import {createTlcFormalVerifier} from './tlc-formal-verification.js';

export function createRegisteredFormalVerifier(solver, implementation) {
  switch (solver?.kind) {
    case undefined:
    case 'z3':
      return createFormalVerifier(solver, implementation);
    case 'tlc':
      return createTlcFormalVerifier(solver, implementation);
    default:
      throw Error('Unknown registered formal verifier');
  }
}
