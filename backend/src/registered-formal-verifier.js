import {createFormalVerifier} from './formal-verification.js';
import {createTlcFormalVerifier} from './tlc-formal-verification.js';

export function createRegisteredFormalVerifier(solver, implementation) {
  switch (solver?.kind) {
    case undefined:
    case 'z3':
      return createFormalVerifier(solver, implementation);
    case 'tlc':
      if (implementation !== undefined) throw Error('Implementation projection unavailable for TLC');
      return createTlcFormalVerifier(solver);
    default:
      throw Error('Unknown registered formal verifier');
  }
}
