import test from 'node:test';
import assert from 'node:assert/strict';
import { keyBytes, controlOf, wholeLines, inSight } from './phone.mjs';

test('each key of the row is the bytes a keyboard sends for it', () => {
  assert.equal(keyBytes('esc'), '\x1b');
  assert.equal(keyBytes('tab'), '\t');
  assert.deepEqual(['up', 'down', 'right', 'left'].map(name => keyBytes(name)), ['\x1b[A', '\x1b[B', '\x1b[C', '\x1b[D']);
  assert.deepEqual(['up', 'down', 'right', 'left'].map(name => keyBytes(name, { application: true })), ['\x1bOA', '\x1bOB', '\x1bOC', '\x1bOD']);
  // With Ctrl one form, whatever the program asked for.
  for (const application of [false, true]) assert.equal(keyBytes('left', { ctrl: true, application }), '\x1b[1;5D');
  for (const name of ['', 'ctrl', 'enter', 'toString', '__proto__', undefined]) assert.throws(() => keyBytes(name), /no such key/);
});
test('Ctrl makes a control character of one letter, and of nothing else', () => {
  for (let i = 0; i < 26; i++) for (const first of [65, 97]) assert.equal(controlOf(String.fromCharCode(first + i)), String.fromCharCode(i + 1));
  assert.deepEqual(['@', '[', '\\', ']', '^', '_', ' ', '?', '/'].map(controlOf), ['\0', '\x1b', '\x1c', '\x1d', '\x1e', '\x1f', '\0', '\x7f', '\x1f']);
  for (const text of ['', '5', '-', '`', '{', '~', 'ə', 'ç', 'cc', 'c\n', '\r', '\x7f', '\u{1f600}']) assert.equal(controlOf(text), null, JSON.stringify(text));
});
test('a finger moves whole lines, and what is left of its way waits', () => {
  assert.deepEqual(wholeLines(44, 15), { lines: 2, rest: 14 });
  assert.deepEqual(wholeLines(-44, 15), { lines: -2, rest: -14 });
  assert.deepEqual(wholeLines(14, 15), { lines: 0, rest: 14 });
  assert.deepEqual(wholeLines(44, 0), { lines: 0, rest: 0 });
  let rest = 0, lines = 0;
  for (let i = 0; i < 100; i++) { const step = wholeLines(rest + 1.5, 15); lines += step.lines; rest = step.rest; }
  assert.equal(lines, 10);
});
test('the session keeps to what a keyboard leaves, and only then', () => {
  assert.deepEqual(inSight({ page: 700, height: 400, top: 0, scale: 1 }), { box: { height: 400, top: 0 }, low: false });
  assert.deepEqual(inSight({ page: 700, height: 400, top: 90, scale: 1 }), { box: { height: 400, top: 90 }, low: false });
  assert.deepEqual(inSight({ page: 390, height: 180, top: -3, scale: 1 }), { box: { height: 180, top: 0 }, low: true });
  // An address bar, a pinch, a page as it is, and one the browser made smaller itself.
  assert.deepEqual(inSight({ page: 700, height: 640, top: 0, scale: 1 }), { box: null, low: false });
  assert.deepEqual(inSight({ page: 700, height: 350, top: 40, scale: 2 }), { box: null, low: false });
  assert.deepEqual(inSight({ page: 700, height: 760, top: 0, scale: 1 }), { box: null, low: false });
  assert.deepEqual(inSight({ page: 180, height: 180, top: 0, scale: 1 }), { box: null, low: true });
});
