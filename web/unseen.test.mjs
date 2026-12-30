import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { hasUnseen, inWords, replaceUnseen } from './unseen.mjs';

// The server keeps the same rule: internal/unseen's test reads the same list.
test('the pages\' rule is the server\'s', () => {
  const hex = point => point.toString(16).toUpperCase().padStart(4, '0'), hidden = point => point <= 0x10ffff && hasUnseen(String.fromCodePoint(point));
  const got = [];
  for (let point = 0; point <= 0x10ffff; point++) {
    if (!hidden(point)) continue;
    const first = point;
    while (hidden(point + 1)) point++;
    got.push(`${hex(first)}-${hex(point)}`);
  }
  assert.deepEqual(got, readFileSync(new URL('../internal/unseen/unseen.txt', import.meta.url), 'utf8').trim().split(/\r?\n/));
});

test('what draws nothing is written as its number', () => {
  assert.equal(inWords('id_rsa\u3164'), 'id_rsa[U+3164]');
  assert.equal(inWords('\u202egnp.\u{e0041}\t'), '[U+202E]gnp.[U+E0041][U+0009]');
  assert.equal(inWords('Rəşad 😀'), 'Rəşad 😀');
  assert.equal(replaceUnseen('a\u00adb\u{e0041}c', '_'), 'a_b_c');
});
