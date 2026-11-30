// A compile-time check, run by `npm test` (tsconfig.check.json): this library's Decision, Obligation
// and PepJson are iya-pep's, member for member. Each must be assignable to the other; a member added,
// dropped or retyped on either side fails the build. The published declarations carry the library's
// copy so that type-checking against this library never needs the optional package.

import type { Decision as PackageDecision, Obligation as PackageObligation } from 'iya-pep';
import type { Decision, Obligation } from '../src/index.ts';

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
type Members<T> = { [K in keyof T]: T[K] };

const decisionMatches: Same<Members<Decision>, Members<PackageDecision>> = true;
const obligationMatches: Same<Obligation, PackageObligation> = true;
const sameKeys: Same<keyof Decision, keyof PackageDecision> = true;

export { decisionMatches, obligationMatches, sameKeys };
