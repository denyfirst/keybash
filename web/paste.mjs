import { hasUnseen, replaceUnseen } from './unseen.mjs';

export const MAX_INPUT = 32768;
const encoder = new TextEncoder();

// What a paste sends. A desktop gets the text's own bytes, its line ends as
// Windows' CRLF. A terminal gets what xterm sends: each line end as one Enter
// (\r) and, when the program asked for bracketed paste, its two six-byte
// marks around the text. The limit counts those bytes, so a paste is sent
// whole or refused, never cut.
export const textBytes = text => encoder.encode(text).length;
export function pasteBytes(text, bracketed = false) {
  return textBytes(text.replace(/\r?\n/g, '\r')) + (bracketed ? 12 : 0);
}

// What a terminal may be given of a pasted text: no control character but tab
// and line ends. The program there would take each as a key: an Escape could
// end its bracketed paste, and what follows would run at once. A text too long
// to paste is left as it is: inspectPaste refuses it.
export function terminalText(text) {
  if (typeof text !== 'string' || text.length > 2 * MAX_INPUT) return { text, removed: 0 };
  const left = text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]/gu, '');
  return { text: left, removed: text.length - left.length };
}

// measure: the bytes the paste sends; a desktop's unless a terminal says.
export function inspectPaste(text, measure = textBytes) {
  if (typeof text !== 'string' || text.length > 2 * MAX_INPUT || measure(text) > MAX_INPUT) {
    return { allowed: false, review: false, preview: '' };
  }
  // Show hidden characters instead of letting them disguise the review text;
  // tabs and line ends show themselves.
  const preview = replaceUnseen(text, c => {
    const number = c.codePointAt(0).toString(16);
    return '\t\n\r'.includes(c) ? c : number.length > 4 ? `\\u{${number}}` : `\\u${number.padStart(4, '0')}`;
  });
  return { allowed: true, review: hasUnseen(text), preview };
}

export function decodeOutput(buffer, expected) {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength <= 4 || buffer.byteLength > 8196) throw new Error('invalid output');
  const sequence = new DataView(buffer).getUint32(0);
  if (sequence !== expected) throw new Error('unexpected output sequence');
  return { sequence, bytes: new Uint8Array(buffer, 4) };
}
