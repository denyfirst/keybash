import { inspectPaste, terminalText, pasteBytes, decodeOutput, MAX_INPUT } from './paste.mjs';
import { ownedRemote, remoteProof, remoteErrorMessage, endedMessage, notStarted, enterFullscreen, watchFullscreen, nameSession, sessionChrome, saveTextSize } from './remote.mjs';
import { opening } from './opening.mjs';
import { watchConnection, cutOff, quietMessage, backMessage, lostMessage } from './connection.mjs';
import { phoneKeys, swipeScrolls, keepInSight } from './phone.mjs';

const $ = id => document.getElementById(id);
const encoder = new TextEncoder();
const pasteLimit = 'A paste can be at most 32 KiB.';
const mac = /^(Mac|iP)/.test(navigator.platform);
if (mac) $('paste').title = $('paste').title.replace('Ctrl+V', '⌘V');
// The text's size, from 80% to 200% of 13 px in these steps, as the bar's −
// and + or Ctrl+−, Ctrl+= and Ctrl+0 choose it. An owned terminal opens in the
// size its account keeps on the server (one of these numbers on the page's
// body); the page stores nothing itself.
const textSteps = [80, 90, 100, 110, 125, 150, 175, 200];
const textPixels = percent => Math.round(13 * percent / 100);
let textSize = textSteps.includes(Number(document.body.dataset.text)) ? Number(document.body.dataset.text) : 100;
// The last 10,000 lines stay to scroll back to, as in Windows Terminal; they
// live only in this page and go with it.
const term = new globalThis.Terminal({ cols: 100, rows: 30, scrollback: 10000, fontSize: textPixels(textSize),
  fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace', allowProposedApi: false,
  linkHandler: { activate() {} }, theme: { background: '#0e1013', foreground: '#cdd1de', cursor: '#e5e7eb', selectionBackground: '#444753' } });
term.open($('terminal'));
// Drawn on the GPU where the browser offers WebGL 2: about twice as fast as
// the page's own text at full screen. Without it, or once the GPU drops the
// drawing, the page's text draws it as before; the session goes on.
if (globalThis.WebglAddon) {
  try {
    const gpu = new globalThis.WebglAddon.WebglAddon();
    gpu.onContextLoss(() => { gpu.dispose(); delete document.body.dataset.renderer; });
    term.loadAddon(gpu);
    document.body.dataset.renderer = 'gpu';
  } catch { /* no WebGL 2 here: the page's text draws the terminal */ }
}
term.parser.registerOscHandler(52, () => true); // Remote output never writes the local clipboard.
term.parser.registerOscHandler(8, () => true);  // No remotely supplied clickable hyperlinks.
if (!ownedRemote) term.write('\x1b[2mKeybash terminal lab\r\nEnter the one-time sign-in code to open a session.\x1b[0m\r\n');
let socket = null, expected = 1, pendingPaste = '', connected = false;
let retired = false, parting = false; // parting: this page closes the socket itself
const chrome = sessionChrome();
const keys = phoneKeys({ term, paste: () => void pasteClipboard() });
swipeScrolls(term, $('terminal'));
keepInSight(document.querySelector('.session'));
function retireTerminal() {
  if (retired) return;
  retired = true; term.dispose(); $('terminal').replaceChildren();
}
function notice(text) { $('notice').textContent = text; }
function clearPaste() { pendingPaste = ''; $('paste-preview').value = ''; }
function updateState(active) {
  connected = active;
  $('status').textContent = active ? 'Connected' : 'Not connected';
  $('status').classList.remove('waiting');
  $('status').classList.toggle('connected', active);
  for (const id of ['copy', 'paste', 'fullscreen', 'disconnect']) $(id).disabled = !active;
  keys.enable(active);
  showTextSize();
  if (!active && document.fullscreenElement) void document.exitFullscreen().catch(() => {});
}
function showTextSize() {
  $('text-percent').textContent = `${textSize}%`;
  $('text-reset').setAttribute('aria-label', `Text size ${textSize}%`);
  $('text-reset').disabled = !connected;
  $('text-smaller').disabled = !connected || textSize === textSteps[0];
  $('text-larger').disabled = !connected || textSize === textSteps.at(-1);
}
// A new size shows at once. xterm measures its new cells before the
// terminal takes the columns and rows they leave, and tells the server. An
// owned terminal keeps the size with its account once the steps settle; the
// saves go one after another, each with the size as it is when it goes.
let textTimer = 0, textSaving = Promise.resolve();
function setTextSize(next) {
  if (!connected || retired || !textSteps.includes(next) || next === textSize) return;
  textSize = next; term.options.fontSize = textPixels(next); showTextSize();
  requestAnimationFrame(() => resize());
  if (!ownedRemote) return;
  clearTimeout(textTimer);
  textTimer = setTimeout(() => {
    textSaving = textSaving.then(() => saveTextSize(textSize)).catch(() => notice('The text size was not saved: it lasts until you leave this page.'));
  }, 700);
}
function stepText(by) {
  const at = textSteps.indexOf(textSize);
  setTextSize(textSteps[Math.min(textSteps.length - 1, Math.max(0, at + by))]);
}
// A click gives the keys back to the terminal, so typing goes on at once.
// From the keyboard the button keeps them, unless it has just reached its
// end and turned off.
for (const [id, act] of [['text-smaller', () => stepText(-1)], ['text-larger', () => stepText(1)], ['text-reset', () => setTextSize(100)]]) {
  $(id).addEventListener('click', event => { act(); if (event.detail > 0 || $(id).disabled) term.focus(); });
}
showTextSize();
function sendInput(data) {
  if (!connected || socket?.readyState !== WebSocket.OPEN) return;
  const bytes = encoder.encode(data);
  if (bytes.byteLength > MAX_INPUT || socket.bufferedAmount > 65536) { notice('Input limit exceeded.'); return; }
  socket.send(bytes);
}
term.onData(data => { const typed = keys.typed(data); if (typed) sendInput(typed); });
// A paste is sent whole or not at all: the limit counts what xterm will send,
// with the marks of a bracketed paste when the program asked for them.
const terminalBytes = text => pasteBytes(text, term.modes.bracketedPasteMode);
function requestPaste(pasted) {
  if (!connected) return;
  keys.release(); // the text is no letter of the row's Ctrl
  const { text, removed } = terminalText(pasted);
  const inspection = inspectPaste(text, terminalBytes);
  if (!inspection.allowed) { notice(pasteLimit); return; }
  notice('');
  if (!text) { if (removed) notice('Nothing was pasted: the text held only control characters.'); return; }
  if (inspection.review || removed) {
    pendingPaste = text;
    $('paste-preview').value = inspection.preview;
    $('paste-removed').hidden = !removed;
    $('paste-removed').textContent = removed ? `${removed === 1 ? 'One control character was' : `${removed} control characters were`} taken out: the server would have taken ${removed === 1 ? 'it for a key' : 'them for keys'} you pressed.` : '';
    $('paste-review').showModal();
    $('cancel-paste').focus();
  } else { term.paste(text); term.focus(); }
}
// Capture before xterm's textarea listener so Ctrl+V cannot bypass review.
$('terminal').addEventListener('paste', event => {
  event.preventDefault(); event.stopImmediatePropagation();
  requestPaste(event.clipboardData?.getData('text/plain') ?? '');
}, true);
$('confirm-paste').addEventListener('click', () => {
  const text = pendingPaste;
  $('paste-review').close(); clearPaste();
  if (!connected) return;
  // The program may have asked for bracketed paste while the text was shown.
  if (!inspectPaste(text, terminalBytes).allowed) { notice(pasteLimit); return; }
  term.paste(text); term.focus();
});
$('paste-review').addEventListener('close', () => {
  // A queued close event may arrive after a new review has opened.
  if (!$('paste-review').open) clearPaste();
});
function panel(text, copy) {
  if (!connected) return;
  $('clipboard-text').value = text;
  $('clipboard-text').readOnly = copy;
  $('panel-paste').hidden = copy;
  $('clipboard-help').textContent = copy ? 'Select the text and copy it with your browser.' : 'Paste the text here; after the review it goes to the terminal.';
  $('clipboard-panel').showModal(); $('clipboard-text').focus();
  if (copy) $('clipboard-text').select();
}
async function copySelection() {
  if (!connected) return;
  const selection = term.getSelection();
  if (!connected || !selection) return;
  if (!inspectPaste(selection).allowed) { notice('The selection is too large to copy.'); return; }
  try { await navigator.clipboard.writeText(selection); notice('Text copied.'); }
  catch { panel(selection, true); }
}
$('copy').addEventListener('click', copySelection);
async function pasteClipboard() {
  try { requestPaste(await navigator.clipboard.readText()); }
  catch { panel('', false); }
}
$('paste').addEventListener('click', pasteClipboard);
$('panel-paste').addEventListener('click', () => {
  const text = $('clipboard-text').value;
  $('clipboard-panel').close(); $('clipboard-text').value = ''; requestPaste(text);
});
$('clipboard-panel').addEventListener('close', () => {
  if (!$('clipboard-panel').open) $('clipboard-text').value = '';
});
term.attachCustomKeyEventHandler(event => {
  if (event.type === 'keydown' && ((event.ctrlKey && event.shiftKey) || event.metaKey) && event.key.toLowerCase() === 'c' && term.hasSelection()) {
    event.preventDefault(); void copySelection(); return false;
  }
  // Ctrl+V is the browser's paste, which comes through the review above: sent
  // as a key, it would have the shell take the next paste's first character
  // literally and run its lines. A Mac pastes with ⌘V and keeps Ctrl+V for the
  // server.
  if (!mac && event.ctrlKey && !event.shiftKey && !event.altKey && !event.metaKey && event.keyCode === 86) return false;
  // Ctrl+= (or Ctrl++, the keypad's too), Ctrl+− and Ctrl+0 size the text, as
  // in Windows Terminal, instead of zooming the whole page. Ctrl+_ is still
  // the shell's undo.
  if ((event.ctrlKey || event.metaKey) && !event.altKey) {
    const by = event.key === '=' || event.key === '+' ? 1 : event.key === '-' ? -1 : event.key === '0' ? 0 : null;
    if (by !== null) {
      event.preventDefault();
      if (event.type === 'keydown') { if (by) stepText(by); else setTextSize(100); }
      return false;
    }
  }
  return true; // Plain Ctrl+C retains remote interrupt behavior.
});
// The terminal takes every whole cell its area holds, measured from xterm's
// own screen and scroll bar rather than assumed, so it fills a full screen.
function resize() {
  if (!connected || socket?.readyState !== WebSocket.OPEN) return;
  const area = $('terminal'), style = getComputedStyle(area);
  const screen = term.element?.querySelector('.xterm-screen')?.getBoundingClientRect();
  const viewport = term.element?.querySelector('.xterm-viewport');
  const cellWidth = screen?.width && term.cols ? screen.width / term.cols : 7.83;
  const cellHeight = screen?.height && term.rows ? screen.height / term.rows : 15;
  const scrollBar = viewport ? viewport.offsetWidth - viewport.clientWidth : 0;
  const width = area.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) - scrollBar;
  const height = area.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
  const columns = Math.max(20, Math.min(500, Math.floor(width / cellWidth)));
  const rows = Math.max(5, Math.min(200, Math.floor(height / cellHeight)));
  term.resize(columns, rows);
  $('size').textContent = `${columns} × ${rows}`;
  socket.send(JSON.stringify({ type: 'resize', columns, rows }));
}
let resizeTimer;
new ResizeObserver(() => { clearTimeout(resizeTimer); resizeTimer = setTimeout(resize, 120); }).observe($('terminal'));
function connect(proof=null) {
  expected = 1;
  socket = new WebSocket(`${location.origin.replace('https:', 'wss:')}${ownedRemote?'/api/remote/socket':'/lab/socket'}`);
  socket.binaryType = 'arraybuffer';
  const activate = () => { opened = true; watch = watched(); term.reset(); updateState(true); resize(); term.focus(); notice(''); opening.ready(); };
  const timer=setTimeout(()=>socket.close(),15000);
  let why = null, opened = false, watch = null, over = false;
  // The end: once, whether the socket closed or the connection was lost.
  const finish = lost => {
    if (over) return;
    over = true; watch?.stop(); clearTimeout(timer);
    updateState(false); clearPaste();
    retireTerminal();
    for (const id of ['paste-review', 'clipboard-panel']) if ($(id).open) $(id).close();
    $('clipboard-text').value = ''; notice(lost ? lostMessage : why ?? (opened ? 'Session closed.' : 'The terminal could not be opened. Connect again to try once more.'));
    chrome.end({ lost, ours: why === notStarted });
  };
  const watched = () => watchConnection({
    quiet: () => { $('status').textContent = 'No answer'; $('status').classList.add('waiting'); notice(quietMessage); },
    back: () => { updateState(true); notice(backMessage); },
    lost: () => { finish(true); socket.close(); }
  });
  socket.onopen = () => {opening.made(3);if(proof){socket.send(JSON.stringify(proof));proof=null;}else{clearTimeout(timer);activate();}};
  socket.onmessage = event => {
    // Before it is ready, the socket may say why it will not be: the server
    // refused the account's key or password.
    if(ownedRemote&&!connected){if(event.data!=='{"type":"ready"}'){why=endedMessage(event.data);socket.close();return;}clearTimeout(timer);activate();return;}
    if (!connected || retired || watch.heard(event.data)) return;
    if (typeof event.data === 'string') { why = endedMessage(event.data); parting = true; socket.close(); return; }
    try {
      // Each frame is acknowledged after xterm has parsed it; the server keeps
      // at most a small window unacknowledged, so long output stays bounded.
      const frame = decodeOutput(event.data, expected++);
      term.write(frame.bytes, () => {
        if (connected && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'ack', sequence: frame.sequence }));
      });
    } catch { parting = true; socket.close(1008, 'invalid output'); }
  };
  // The gateway says why before it closes a session, so an open one that is
  // cut off without a word lost its connection.
  socket.onclose = event => finish(opened && !parting && cutOff(event));
  socket.onerror = () => notice('The connection could not be opened.');
}
$('login').addEventListener('submit', async event => {
  event.preventDefault();
  const code = $('code').value;
  $('code').value = '';
  try {
    const response = await fetch('/lab/grant', { method: 'POST', headers: { 'Content-Type': 'text/plain', 'X-Keybash-Lab': '1' }, body: code, credentials: 'same-origin' });
    if (!response.ok) throw new Error('refused');
    $('login-panel').hidden = true; connect();
  } catch { notice('The sign-in code was not accepted.'); }
});
$('disconnect').addEventListener('click', async () => {
  updateState(false); clearPaste(); retireTerminal();
  parting = true; socket?.close();
  if(!ownedRemote)try { await fetch('/lab/logout', { method: 'POST', headers: { 'X-Keybash-Lab': '1' }, credentials: 'same-origin', signal: AbortSignal.timeout(5000) }); } catch {}
});
watchFullscreen($('fullscreen'), () => { if (!retired) term.focus(); });
$('fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) void document.exitFullscreen().catch(() => {});
  else if (connected) void enterFullscreen(document.querySelector('.session')).catch(() => notice('The browser did not allow full screen.'));
});
window.addEventListener('pagehide',()=>{parting=true;socket?.close();retireTerminal();clearPaste();});
window.addEventListener('pageshow',event=>{if(event.persisted)location.reload();});
// The lab's page alone asks for its code; an owned session opens by itself.
if(!ownedRemote){opening.leave();updateState(false);$('login-panel').hidden=false;}
if(ownedRemote){opening.made(2);void nameSession('Keybash');void remoteProof().then(proof=>{if(!retired)connect(proof);}).catch(error=>{updateState(false);notice(remoteErrorMessage(error));chrome.end();});}
