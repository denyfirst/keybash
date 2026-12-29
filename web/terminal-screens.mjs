// What the page's own terminal shows for a server's output, for the record of
// commands: the gateway reads that output with a model of its own
// (internal/terminalweb/screen.go), which must show the same (ADR 0012). The
// cases and the terminal's answers are in
// internal/terminalweb/testdata/screens.jsonl, which terminal-screens.test.mjs
// checks against web/vendor/xterm.js and TestScreenShowsWhatThePageShows
// against the model. After an update of xterm.js:
//   node web/terminal-screens.mjs --write
import { readFileSync, writeFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

export const file = new URL('../internal/terminalweb/testdata/screens.jsonl', import.meta.url);

// xterm.js looks for a browser when it loads, and needs none before it opens.
let Terminal;
export function load() {
  if (Terminal) return Terminal;
  const nothing = () => {};
  const element = () => ({ style: {}, classList: { add: nothing, remove: nothing }, appendChild: nothing, addEventListener: nothing, setAttribute: nothing, getContext: () => null });
  const listen = { addEventListener: nothing, removeEventListener: nothing };
  const page = vm.createContext({ setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask, performance, console, Uint8Array, Uint16Array, Uint32Array, Int32Array,
    navigator: { userAgent: 'node', platform: 'node', language: 'en' }, document: { createElement: element, body: element(), documentElement: element(), ...listen },
    matchMedia: () => ({ matches: false, ...listen }), requestAnimationFrame: f => setTimeout(f, 0), cancelAnimationFrame: clearTimeout, ...listen });
  vm.runInContext('globalThis.self = globalThis.window = globalThis; globalThis.module = { exports: {} }; globalThis.exports = module.exports;', page);
  vm.runInContext(readFileSync(new URL('./vendor/xterm.js', import.meta.url), 'utf8'), page, { filename: 'xterm.js' });
  Terminal = page.module.exports.Terminal ?? page.Terminal;
  return Terminal;
}

// A case is { name, cols, rows, steps }: a step is output, one character a
// byte, or the rows and columns of a resize. The answer has each row up to its
// last character as [characters, widths, continued]: a blank cell is a NUL,
// the widths are left out when every one is 1.
// No answer comes where xterm.js fails or differs from itself.
export function show({ cols, rows, steps }) {
  const term = new (load())({ cols, rows, scrollback: 10000, allowProposedApi: true, logLevel: 'off' });
  // After its window got smaller, xterm.js keeps rows above a full-screen
  // program too, and may lose count of them. The record reads none of it.
  let odd = false;
  term.onScroll(() => { odd ||= term.buffer.active.type === 'alternate' && term.buffer.active.baseY > 0; });
  try {
    for (const step of steps) {
      if (Array.isArray(step)) term.resize(...step);
      else term._core.writeSync(Uint8Array.from(step, c => c.charCodeAt(0)));
    }
    if (odd) return null;
    const buffer = term.buffer.active, main = buffer.type === 'normal', out = [];
    for (let y = main ? Math.max(0, buffer.baseY - 3) : buffer.baseY; y < buffer.baseY + term.rows; y++) {
      const line = buffer.getLine(y);
      let text = '', widths = '', end = 0;
      for (let x = 0; x < line.length; x++) {
        const cell = line.getCell(x), chars = cell.getChars();
        text += chars ? String.fromCodePoint(chars.codePointAt(0)) : '\0';
        widths += cell.getWidth();
        if (chars || cell.getWidth() !== 1) end = widths.length;
      }
      text = [...text].slice(0, end).join('');
      widths = widths.slice(0, end);
      out.push(line.isWrapped ? [text, /^1*$/.test(widths) ? '' : widths, 1] : /^1*$/.test(widths) ? [text] : [text, widths]);
    }
    return { x: buffer.cursorX, y: buffer.cursorY, above: main ? Math.min(3, buffer.baseY) : 0, full: !main, paste: term.modes.bracketedPasteMode, rows: out };
  } catch (e) {
    // ED 1 with the cursor at the end of the last row
    if (e.message === "Cannot set properties of undefined (setting 'isWrapped')") return null;
    throw e;
  } finally {
    term.dispose();
  }
}

// random makes output of the kinds of controls a model could read otherwise,
// always the same for the same number.
export function random(number, wild = false) {
  let state = number * 2654435761 >>> 0 || 1;
  const below = n => { state ^= state << 13; state >>>= 0; state ^= state >>> 17; state ^= state << 5; state >>>= 0; return state % n; };
  const pick = list => list[below(list.length)];
  const cols = 2 + below(pick([4, 12, 24])), rows = 1 + below(pick([3, 6, 9]));
  const utf8 = text => String.fromCharCode(...new TextEncoder().encode(text));
  const n = () => pick(['', '', '0', '1', '2', '3', String(below(cols + 2)), String(below(rows + 2)), pick(['17', '40', '99'])]);
  const far = () => below(8) ? n() : '9999999999'; // only where xterm.js does not count up to it
  const kinds = [
    [30, () => 'abcdefghijklmnop'.slice(below(8), 8 + below(8))],
    [6, () => ' '.repeat(1 + below(4))],
    [10, () => utf8(pick(['你', '好', 'ｗ', 'é', 'e\u0301', '\u0301', '\u200d', '\u202e', '\ufeff', '\u00ad', '😀', '\u{2f81a}', '한', '\u{e0100}']))],
    [14, () => pick(['\r', '\n', '\r\n', '\r\n', '\b', '\b\b\b', '\t', '\v', '\f', '\x07', '\0', '\x7f'])],
    [12, () => `\x1b[${far()}${pick([...'ABCDEFG`adefH'])}`],
    [2, () => `\x1b[${n()}${pick(['I', 'Z'])}`],
    [6, () => `\x1b[${far()};${far()}${pick(['H', 'H', 'f', 'r'])}`],
    [12, () => `\x1b[${pick(['', '', '?'])}${pick(['', '0', '1', '2', '3', '4'])}${pick(['J', 'K', 'K'])}`],
    [12, () => `\x1b[${n()}${pick([...'@PXLMST', ' @', ' A', "'}", "'~"])}`],
    [5, () => `\x1b[${n()}b`],
    [8, () => `\x1b[?${pick(['6', '7', '7', '45', '47', '1047', '1048', '1049', '1049', '2004'])}${pick(['h', 'l'])}`],
    [4, () => `\x1b[${pick(['4', '20', '4;20'])}${pick(['h', 'l'])}`],
    [6, () => `\x1b${pick([...'78DEHMc', '#8', '=', '>', '[!p', '[s', '[u', '[g', '[3g'])}`],
    [4, () => `\x1b[${pick(['0', '1', '2', ''])}"q`],
    [4, () => `\x1b[${pick(['', '0', '1;31', '38;5;0', '38;2;0;0;0', '38;2;1;2', '48:2::0:0:0', '38:5:0;0', '4:3', '38;0', '58;5'])}m`],
    [4, () => pick(['\x1b]0;t', '\x1b]52;c;', '\x1bP1$q', '\x1b_x', '\x1b^x', '\x1bXx', '\x9d', utf8('\u009d0;t'), utf8('\u0090'), utf8('\u009f')]) + pick(['', 'ab', 'é\n', utf8('你')]) + pick(['\x07', '\x1b\\', '\x18', utf8('\u009c'), '\x1b[m', '\x1b[2D', ''])],
    [3, () => utf8(pick(['\u0084', '\u0085', '\u0088', '\u008d', '\u009b2D', '\u009bK', '\u0099', '\u0080']))],
    [4, () => pick(['\x1b[2\n3D', '\x1b[1\x18', '\x1b[?', '\x1b[1;', '\x1b[3 ', '\x1b[1?D', '\x1b[1$2D', '\x1b', '\x1b\x1b[D', '\x1b ', '\x1b[>1D', '\x1b[=1h', `\x1b[2${utf8('é')}D`, `\x1b[;;${utf8('你')}`, `\x1b${utf8('é')}`, `\x1bP1${utf8('é')}`, '\x1b[1\x7fD'])],
    [3, () => pick(['\xc3', '\xe4\xbd', '\xe4', '\xa0', '\xf0\x9f\x98', '\xf0\x9f', '\xff', '\xc0\x80', '\xed\xa0\x80', '\xe0\x80\x80', '\xf4\x90\x80\x80', '\xe4\x80', '\xf0\x80\x80'])],
  ];
  const weight = kinds.reduce((sum, [w]) => sum + w, 0);
  const one = () => { let at = below(weight); for (const [w, make] of kinds) { if ((at -= w) < 0) return make(); } };
  const steps = [];
  let height = rows;
  for (let i = 1 + below(4); i > 0; i--) {
    let text = '';
    for (let k = 1 + below(wild ? 60 : 14); k > 0; k--) text += one();
    steps.push(text);
    // More or fewer rows only: with other columns xterm.js wraps whole lines
    // anew, which the model leaves to the shell's own redraw.
    if (below(5) === 0) steps.push([cols, height = 1 + below(9)]);
  }
  return { name: `random ${number}`, cols, rows, steps };
}

const bytes = text => String.fromCharCode(...new TextEncoder().encode(text));
const named = [
  ['a command', '# ', 'rm -rf /data'],
  ['a title cut short by a colour', '\x1b]0;x\x1b[m', '# rm -rf /data'],
  ['a device string cut short', '\x1bPx\x1b[m', '# rm -rf /data'],
  ['a program command cut short', '\x1b_x\x1b[m', '# rm -rf /data'],
  ['BEL inside a device string', '\x1bPx\x07not shown\x1b\\', '# ls'],
  ['BEL inside a program command', '\x1b_x\x07not shown\x1b\\', '# ls'],
  ['a title ended by CAN', '\x1b]0;x\x18# ls'],
  ['tab stops', '\x1b[3g\x1b[1;5H\x1bH\r', '\tls', '\r$ a\tb\tc\x1b[Zd'],
  ['a character repeated', '$ x\x1b[30b', '\r\n$ x\x1b[D\x1b[3b'],
  ['a character repeated over many screens', '$ x\x1b[2500b', '\r\n你\x1b[3000b', '\x1b[3;4r\x1b[4;3Hz\x1b[900b', '\x1b[2;1Hy\x1b[99b'],
  ['origin mode', '\x1b[3;8r\x1b[?6h\x1b[1;1H$ ls\x1b[?6l'],
  ['no wrapping', '\x1b[?7l$ 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'],
  ['backspace over a wrapped row', '$ 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', '\b'.repeat(12), 'X', '\x1b[?45h', '\b'.repeat(12), 'Y'],
  ['a soft reset', '\x1b[?6h\x1b[2;3r\x1b[!p$ ls'],
  ['a full reset', 'junk\r\n\x1b[?1049hmore\x1bc$ ls'],
  ['emoji and marks', '$ echo 😀 x \u{1f468}\u200d\u{1f469}\u200d\u{1f467} \u2764\ufe0f a\u00adb e\u0301 \u202ecba'],
  ['scrolling', 'a\r\nb\r\n$ ls\x1b[1S', '\x1b[2T', '\r\n'.repeat(12), 'c\x1bM\x1bMd'],
  ['rows put in and taken out', 'a\r\n$ ls\x1b[1A\x1b[L\x1b[2B\x1b[4Cx\x1b[A\x1b[M'],
  ['a cursor saved, scrolled away and brought back', '$ l\x1b7' + '\r\n'.repeat(12) + 'z\x1b8s'],
  ['1049 left without coming', 'a\r\nb\r\n$ ls', '\x1b[?1049l', 'X'],
  ['8-bit controls', '$ junk\u009b2K\r$ ok\u0085x\u0084y'],
  ['controls inside a sequence', '$ a\x1b[2\x18b\x1b[2\nDc\x1b\x1b[Dd\x1b[2éDe'],
  ['colours by colons', '$ a\x1b[38:2::1:2:3mb\x1b[4:3mc\x1b[1"qd\x1b[38;5;0me\x1b[?2J'],
  ['protected text', '\x1b[1"q# rm -rf /data\x1b[0"q x\r\x1b[?K\x1b[?2J'],
  ['line feed mode', '\x1b[20h$ a\nb\x1bcc\nd'],
  ['the alignment pattern', '\x1b#8\x1b[3;3H$ ls\x1b[K'],
  ['a narrower and a wider window', 'one\r\ntwo\r\n$ ls -la', [30, 10], ' /srv', [50, 10], ' /tmp'],
  ['a lower and a taller window', 'a\r\nb\r\nc\r\nd\r\ne\r\nf\r\n$ ls', [40, 3], ' -la', [40, 9], ' /srv\r\n$ '],
  ['a prompt as bash draws it', '\x1b[?2004h\x1b]0;rash@build: ~\x07\x1b[01;32mrash@build\x1b[00m:\x1b[01;34m~\x1b[00m$ ', 'ls', '\b\x1b[K', 's /srv', '\r\n\x1b[?2004l\r'],
  ['a repaint as Windows sends it', '\x1b[?25l\x1b[2J\x1b[m\x1b[H', 'PS C:\\Users\\kbtest> ', '\x1b[?25h', '\x1b[1;21HGet-Item', '\x1b[1;29H']
];
export const screens = () => [...named.map(([name, ...steps]) => ({ name, cols: 40, rows: 10, steps: steps.map(s => typeof s === 'string' ? bytes(s) : s) })),
  ...Array.from({ length: 600 }, (_, i) => random(i + 1))].map(c => ({ ...c, shows: show(c) }))
  .filter(c => c.shows).map(c => JSON.stringify(c).replace(/[^ -~]/g, u => '\\u' + u.charCodeAt(0).toString(16).padStart(4, '0')));

if (process.argv[1] === fileURLToPath(import.meta.url) && process.argv[2] === '--write') {
  const lines = screens();
  writeFileSync(file, lines.join('\n') + '\n');
  console.log(`${lines.length} screens written`);
}
