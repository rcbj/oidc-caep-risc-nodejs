// KMAC256 (NIST SP 800-185), the ML-KEM JWE key derivation, against NIST's published KMAC samples
// (KMAC_samples.pdf, Samples #4 to #6: KMAC256, L = 512 bits). The expected outputs are copied from
// that document.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { kmac256 } from '../src/jose/iya-jwe.ts';

const hex = (s: string): Buffer => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const KEY = Buffer.from([...Array(32).keys()].map((i) => 0x40 + i));
const SHORT = Buffer.from([0x00, 0x01, 0x02, 0x03]);
const LONG = Buffer.from([...Array(200).keys()]);
const TAGGED = Buffer.from('My Tagged Application', 'ascii');

const SAMPLES = [
  {
    name: 'Sample #4', data: SHORT, s: TAGGED,
    out: `20 C5 70 C3 13 46 F7 03 C9 AC 36 C6 1C 03 CB 64 C3 97 0D 0C FC 78 7E 9B 79 59 9D 27 3A 68 D2 F7
          F6 9D 4C C3 DE 9D 10 4A 35 16 89 F2 7C F6 F5 95 1F 01 03 F3 3F 4F 24 87 10 24 D9 C2 77 73 A8 DD`,
  },
  {
    name: 'Sample #5', data: LONG, s: new Uint8Array(0),
    out: `75 35 8C F3 9E 41 49 4E 94 97 07 92 7C EE 0A F2 0A 3F F5 53 90 4C 86 B0 8F 21 CC 41 4B CF D6 91
          58 9D 27 CF 5E 15 36 9C BB FF 8B 9A 4C 2E B1 78 00 85 5D 02 35 FF 63 5D A8 25 33 EC 6B 75 9B 69`,
  },
  {
    name: 'Sample #6', data: LONG, s: TAGGED,
    out: `B5 86 18 F7 1F 92 E1 D5 6C 1B 8C 55 DD D7 CD 18 8B 97 B4 CA 4D 99 83 1E B2 69 9A 83 7D A2 E4 D9
          70 FB AC FD E5 00 33 AE A5 85 F1 A2 70 85 10 C3 2D 07 88 08 01 BD 18 28 98 FE 47 68 76 FC 89 65`,
  },
];

describe('KMAC256 (NIST SP 800-185 samples)', () => {
  for (const sample of SAMPLES) {
    it(sample.name, () => {
      assert.equal(kmac256(KEY, sample.data, 64, sample.s).toString('hex'), hex(sample.out).toString('hex'));
    });
  }
});
