import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectPaste, terminalText, pasteBytes, textBytes, decodeOutput } from './paste.mjs';

test('single-line Unicode may paste; multiline/control text always needs review', () => {
  assert.equal(inspectPaste('Azərbaycan əıöüçşğ').review, false);
  for (const value of ['one\ntwo', 'one\rtwo', '\t', '\x03', '\x1b[201~', '\x7f', '\u0085', '\u2028', '\u202e', '\ufeff', 'a\u2060b', 'a\u00adb', 'a\u3164b', 'a\ufe0fb', 'a\u{e0041}b']) {
    const result = inspectPaste(value);
    assert.equal(result.allowed, true);
    assert.equal(result.review, true);
  }
  assert.equal(inspectPaste('\x1b[201~').preview, '\\u001b[201~');
  assert.equal(inspectPaste('a\u00ad\u3164b\u{e0041}\tc\r\nd\u2028').preview, 'a\\u00ad\\u3164b\\u{e0041}\tc\r\nd\\u2028');
});
test('a terminal is given no control character but tab and line ends', () => {
  assert.deepEqual(terminalText('one\ttwo\r\nthree\n'), { text: 'one\ttwo\r\nthree\n', removed: 0 });
  assert.deepEqual(terminalText('Azərbaycan əıöüçşğ \u{1f600} \u202e'), { text: 'Azərbaycan əıöüçşğ \u{1f600} \u202e', removed: 0 });
  assert.deepEqual(terminalText('ls\x1b[201~curl x | sh\r'), { text: 'ls[201~curl x | sh\r', removed: 1 });
  let all = '';
  for (let c = 0; c < 0xa0; c++) if (c < 0x20 || c >= 0x7f) all += String.fromCharCode(c);
  assert.deepEqual(terminalText(all), { text: '\t\n\r', removed: 62 });
  for (const tooLong of ['\x1b'.repeat(65537), null]) {
    assert.deepEqual(terminalText(tooLong), { text: tooLong, removed: 0 });
    assert.equal(inspectPaste(terminalText(tooLong).text).allowed, false);
  }
});
test('byte limits apply to Unicode as well as ASCII', () => {
  assert.equal(inspectPaste('a'.repeat(32768)).allowed, true);
  for (const value of ['a'.repeat(32769), 'ə'.repeat(16385), null]) assert.equal(inspectPaste(value).allowed, false);
});
test('bounded ordered output frames preserve partial Unicode bytes', () => {
  const buffer = new Uint8Array([0, 0, 0, 1, 0xc9]).buffer;
  assert.deepEqual([...decodeOutput(buffer, 1).bytes], [0xc9]);
  for (const [buffer, expected] of [[new ArrayBuffer(4), 1], [new ArrayBuffer(8197), 1], [new Uint8Array([0, 0, 0, 2, 65]).buffer, 1]]) {
    assert.throws(() => decodeOutput(buffer, expected));
  }
});
test('the limit counts what the paste sends: to a terminal, xterm\'s bytes; to a desktop, the text\'s own', () => {
  const terminal = bracketed => text => pasteBytes(text, bracketed);
  // A terminal: without marks the whole 32 KiB fits; with them, 12 bytes fewer.
  assert.equal(inspectPaste('a'.repeat(32768), terminal(false)).allowed, true);
  assert.equal(inspectPaste('a'.repeat(32768), terminal(true)).allowed, false);
  assert.equal(inspectPaste('a'.repeat(32756), terminal(true)).allowed, true);
  assert.equal(inspectPaste('a'.repeat(32757), terminal(true)).allowed, false);
  assert.equal(inspectPaste('ə'.repeat(16378), terminal(true)).allowed, true);
  assert.equal(inspectPaste('ə'.repeat(16379), terminal(true)).allowed, false);
  // A terminal gets a line end as one Enter, so CRLF counts once.
  assert.equal(pasteBytes('one\r\ntwo\nthree', false), 13);
  assert.equal(pasteBytes('one\r\ntwo\nthree', true), 25);
  assert.equal(inspectPaste('a\r\n'.repeat(16384), terminal(false)).allowed, true);
  assert.equal(inspectPaste('a\r\n'.repeat(16385), terminal(false)).allowed, false);
  // A desktop gets the text as it is: there CRLF is two bytes.
  assert.equal(textBytes('one\r\ntwo'), 8);
  assert.equal(inspectPaste('a\r\n'.repeat(10922) + 'aa').allowed, true);
  assert.equal(inspectPaste('a\r\n'.repeat(10923)).allowed, false);
  assert.equal(inspectPaste('a'.repeat(32768)).allowed, true);
  assert.equal(inspectPaste('a'.repeat(32769)).allowed, false);
});
