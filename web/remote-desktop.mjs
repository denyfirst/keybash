// The desktop page on IronRDP (ADR 0008, docs/BROWSER-RDP-PAGE.md). Windows'
// RDP runs here, through the gateway's desktop endpoint and Keybash's RDP
// proxy, which signs in with the stored credential: this page never holds a
// user name or a password. It acts only on what the person does.
import init, { setup, SessionBuilder, DesktopSize, Extension, InputTransaction, DeviceEvent, ClipboardData, RotationUnit } from './vendor/ironrdp/ironrdp_web.js';
import { createRenderer } from './remote-desktop-gfx.mjs';
import { scanCode, sendsRepeat, modifierChanges, onMac, isCommand, commandChanges, withoutCommand, ctrlAltDel, ctrlV, mouseButton, desktopPoint, wheelPixels, wheelStep, pointerPNG, closeReason } from './remote-desktop-input.mjs';
import { pictureScale, scaledSize, nearestScale, pointerCursor, pastePacer, windowsLines, pictureWait, pictureLimit, reopenWait, againMark, endWithoutPicture, pasteWait, pasteNotice } from './desktop-workspace.mjs';
import { inspectPaste } from './paste.mjs';
import { remoteProof, savePicture, saveZoom, remoteErrorMessage, identityChangedMessage, endingMessage, notStarted, enterFullscreen, watchFullscreen, nameSession, sessionChrome } from './remote.mjs';
import { opening } from './opening.mjs';
import { touchDesktop } from './remote-desktop-touch.mjs';
import { watchConnection, cutOff, quietMessage, backMessage, lostMessage } from './connection.mjs';

const $ = id => document.getElementById(id);
// Where the main pointer is a finger the screen is a touchpad (hand, below).
const finger = matchMedia('(pointer: coarse)').matches;
document.querySelector('.session').classList.toggle('touch', finger);
const chrome = sessionChrome();
const canvas = $('screen-canvas'), desktop = $('desktop');
// Opened again by the page itself after Windows ended a desktop that showed
// no picture (endWithoutPicture); the mark leaves the address at once.
const again = location.hash === againMark;
if (again) history.replaceState(null, '', location.pathname + location.search);
// A picture has arrived: a frame of Windows' graphics pipeline, or a bitmap
// IronRDP drew itself on this canvas (a server without the pipeline).
let blitted = false;
{
  const screen = canvas.getContext('2d'), blit = screen.putImageData;
  screen.putImageData = function (...args) { blitted = true; return blit.apply(this, args); };
}
const endpoint = `${location.origin.replace(/^https:/, 'wss:')}/api/remote/desktop`;
// From asking for the desktop to its answer at most this long, then the page
// says so. The page's own module (about 7.5 MB) comes before it, in the time
// the network takes.
const startLimit = 20000;
// The proxy reads the browser's RDP as a byte stream; no message is larger
// than this, well under the gateway's 64 KiB.
const messageLimit = 16384;
// What the desktop looks like: ClearType text and the window theme, as
// Windows' own client shows them; wallpaper, menu animations and live window
// dragging off, as guacd had them (MS-RDPBCGR 2.2.1.11.1.1.1).
const lookFlags = 0x01 | 0x02 | 0x04 | 0x80;

// IronRDP opens the page's one WebSocket itself and does not pass its close
// on, yet the gateway says in that close why the desktop ended. So the page's
// WebSocket opens only to the desktop endpoint, and its close is kept. The
// gateway's word that it is still there (connection.mjs) is for the page alone:
// this listener is the first, and IronRDP never sees it.
const sockets = new Set();
let watch = null;
let ending = null, closeSeen = () => {};
const closeArrived = new Promise(resolve => { closeSeen = resolve; });
const BrowserSocket = globalThis.WebSocket;
class DesktopSocket extends BrowserSocket {
  constructor(url, protocols) {
    if (url !== endpoint || protocols !== undefined) throw new DOMException('Only the desktop endpoint', 'SecurityError');
    super(url);
    sockets.add(this);
    this.addEventListener('message', event => {
      watch?.heard(event.data);
      if (typeof event.data === 'string') event.stopImmediatePropagation();
    });
    this.addEventListener('close', event => {
      sockets.delete(this); ending ??= { code: event.code, reason: event.reason }; closeSeen();
      // IronRDP hears it too and ends the session. Should it not, the page does.
      if (live) setTimeout(() => void finish(connectionLost), 1000);
    });
  }
}
Object.defineProperty(globalThis, 'WebSocket', { value: DesktopSocket, writable: false, configurable: false });

// Windows' graphics pipeline is drawn by the page (remote-desktop-gfx.mjs).
const renderer = createRenderer();
Object.defineProperty(globalThis, '__keybashGfx', {
  value: Object.freeze({ apply(target, bytes) { if (target !== canvas) throw new Error('not this desktop'); return renderer.apply(target, bytes); } }),
  writable: false, configurable: false
});

const connectionLost = 'The connection to the desktop was lost.';
const stoppedAnswering = 'The desktop stopped answering, so it was closed.';
const drewNothing = 'This browser stopped drawing the desktop, so it was closed. Open it again.';
let session = null, live = false, stopped = false, retired = false, userEnded = false, pictureTimer = 0;
let scale = 1, screen = 'fit', lastAsked = '', sizeTimer = 0;
// The zoom, 100% to 200%, from the bar's − and +: Fit asks Windows for the
// space divided by it, and each of Windows' pixels shows that much larger, as
// on a smooth picture; a fixed size shows as large as the space allows. It is
// kept with the account on the server and arrives on the page's body. The
// keys stay with Windows, whose own programs zoom with Ctrl+= and Ctrl+−.
const zoomSteps = [100, 110, 125, 150, 175, 200];
let zoom = zoomSteps.includes(Number(document.body.dataset.zoom)) ? Number(document.body.dataset.zoom) : 100;
let picture = ['smooth', 'sharp'].includes(document.body.dataset.picture) ? document.body.dataset.picture : '';

function send(...events) {
  if (!live || !session) return;
  const transaction = new InputTransaction();
  for (const event of events) transaction.addEvent(event);
  try { session.applyInputs(transaction); } catch { void finish(stoppedAnswering); }
}
// When the module itself stops, by a fault or at the most memory it may have,
// its session never ends, and no call of the page's need fail: the browser
// tells the window alone. The last picture must not stay as if it were live.
function moduleStopped(error) {
  if (error instanceof WebAssembly.RuntimeError) void finish(live ? stoppedAnswering : notOpened);
}
window.addEventListener('error', event => moduleStopped(event.error));
window.addEventListener('unhandledrejection', event => moduleStopped(event.reason));

// Keys. Windows gets each key's scan code; a held modifier or lock key once.
// command: on a Mac, ⌘ is down and was held for nothing yet.
const mac = onMac(navigator.platform), down = new Set();
let lockSync = true, command = false;
if (mac) for (const [id, word] of [['paste', 'title'], ['paste-text', 'placeholder']]) $(id)[word] = $(id)[word].replace('Ctrl+V', '⌘V');
if (mac) { const hint = $('copy-panel').querySelector('.hint'); hint.textContent = hint.textContent.replace('Ctrl+C', '⌘C'); }
function syncLocks(event) {
  if (!lockSync || !live) return;
  lockSync = false;
  // A Mac has no NumLock, and the keys of its number pad are always numbers.
  try { session.synchronizeLockKeys(event.getModifierState('ScrollLock'), mac || event.getModifierState('NumLock'), event.getModifierState('CapsLock'), event.getModifierState('KanaMode')); } catch {}
}
function releaseAll() {
  down.clear(); command = false;
  if (live) try { session.releaseAllInputs(); } catch {}
}
// Windows' modifiers brought in line with the event's own (modifierChanges).
function matched(event) {
  return changed(modifierChanges(mac && event.metaKey ? withoutCommand(event) : event, down));
}
function changed({ press = [], release = [] }) {
  const events = [];
  for (const code of release) { down.delete(code); events.push(DeviceEvent.keyReleased(scanCode(code))); }
  for (const code of press) { down.add(code); events.push(DeviceEvent.keyPressed(scanCode(code))); }
  return events;
}
desktop.addEventListener('focus', () => { lockSync = true; });
desktop.addEventListener('blur', releaseAll);
let copyAsked = 0;
desktop.addEventListener('keydown', event => { if (live && event.target === desktop) keyDown(event); });
desktop.addEventListener('keyup', event => { if (live) keyUp(event); });
// A Mac's keys that are not as a PC's (remote-desktop-input.mjs); true when that
// was all there is to do. ⌘ waits for what it is held for, and alone it is the
// Windows key as it comes up. Caps Lock comes down as it goes on and up as it
// goes off, so Windows gets its state. Clear, in NumLock's place, is not sent.
function macKeyDown(event) {
  const code = event.code;
  if (isCommand(code)) command = true;
  else if (code === 'CapsLock') { lockSync = true; syncLocks(event); }
  else if (code !== 'NumLock') {
    if (!event.metaKey) return false;
    command = false;
    if (!sendsRepeat(code)) return false;
    const letter = event.key.toLowerCase(), scan = scanCode(code);
    // The browser's paste event brings the text.
    if (letter === 'v' && !event.shiftKey && !event.ctrlKey && !event.altKey) return true;
    if (letter === 'c') copyAsked = Date.now();
    if (scan !== null) { const around = commandChanges(event, down), before = changed(around); send(...before, DeviceEvent.keyPressed(scan), DeviceEvent.keyReleased(scan), ...changed({ release: around.after })); }
  }
  event.preventDefault();
  return true;
}
function macKeyUp(event) {
  if (event.code === 'CapsLock') { lockSync = true; syncLocks(event); return true; }
  if (!isCommand(event.code)) return false;
  event.preventDefault();
  const alone = command, before = changed({ release: [...down].filter(isCommand) });
  command = false;
  if (alone) before.push(DeviceEvent.keyPressed(scanCode('MetaLeft')), DeviceEvent.keyReleased(scanCode('MetaLeft')));
  if (before.length) send(...before);
  return true;
}
function keyDown(event) {
  syncLocks(event);
  if (mac && macKeyDown(event)) return;
  const code = event.code, ctrl = event.ctrlKey && !event.altKey;
  // Ctrl+Shift+C copies what the remote copied, here.
  if (ctrl && event.shiftKey && code === 'KeyC') { event.preventDefault(); void copy(); return; }
  // Ctrl+V: the browser's paste event brings the text, which goes to the
  // remote with the remote's own Ctrl+V. On a Mac Ctrl+V is no paste of the
  // browser's, so there the page asks for the text as the Paste button does.
  if (ctrl && !event.shiftKey && code === 'KeyV') { if (mac) { event.preventDefault(); void askPaste(); } return; }
  // Ctrl+C still goes to the remote; it also lets the next copy, within five
  // seconds, come to this computer.
  if (ctrl && code === 'KeyC') copyAsked = Date.now();
  event.preventDefault();
  const scan = scanCode(code), before = matched(event);
  if (scan === null || (event.repeat && !sendsRepeat(code))) { if (before.length) send(...before); return; }
  down.add(code);
  send(...before, DeviceEvent.keyPressed(scan));
}
function keyUp(event) {
  if (mac && macKeyUp(event)) return;
  const before = matched(event);
  if (!down.has(event.code)) { if (before.length) send(...before); return; }
  event.preventDefault();
  down.delete(event.code);
  send(...before, DeviceEvent.keyReleased(scanCode(event.code)));
}

// The pointer: moves at most once a display frame, the wheel likewise.
let pendingMove = null, moveFrame = 0, wheel = { x: 0, y: 0 }, wheelFrame = 0;
const byHand = event => hand !== null && event.pointerType === 'touch';
const where = event => desktopPoint(event.clientX, event.clientY, canvas.getBoundingClientRect(), canvas.width, canvas.height);
function flushMove() {
  moveFrame = 0;
  const p = pendingMove;
  pendingMove = null;
  if (p) send(DeviceEvent.mouseMove(p.x, p.y));
}
canvas.addEventListener('pointermove', event => {
  if (!live || byHand(event)) return;
  pendingMove = where(event) ?? pendingMove;
  if (pendingMove && !moveFrame) moveFrame = requestAnimationFrame(flushMove);
});
function dropMove() { cancelAnimationFrame(moveFrame); moveFrame = 0; pendingMove = null; }
function button(event, pressed) {
  const id = mouseButton(event.button);
  if (!live || id === null) return;
  event.preventDefault();
  dropMove();
  const p = where(event), before = matched(event);
  const press = pressed ? DeviceEvent.mouseButtonPressed(id) : DeviceEvent.mouseButtonReleased(id);
  send(...before, ...(p ? [DeviceEvent.mouseMove(p.x, p.y)] : []), press);
}
canvas.addEventListener('pointerdown', event => {
  if (!live || byHand(event)) return;
  focusKeys();
  syncLocks(event);
  try { canvas.setPointerCapture(event.pointerId); } catch {}
  button(event, true);
});
canvas.addEventListener('pointerup', event => { if (!byHand(event)) button(event, false); });
canvas.addEventListener('pointercancel', event => { if (!byHand(event)) releaseAll(); });
canvas.addEventListener('contextmenu', event => event.preventDefault());
function flushWheel() {
  wheelFrame = 0;
  if (!live) { wheel = { x: 0, y: 0 }; return; }
  const v = wheelStep(wheel.y), h = wheelStep(wheel.x), events = [];
  if (v.step) events.push(DeviceEvent.wheelRotations(true, v.step, RotationUnit.Pixel));
  if (h.step) events.push(DeviceEvent.wheelRotations(false, h.step, RotationUnit.Pixel));
  wheel = { x: h.rest, y: v.rest };
  if (events.length) send(...events);
  if (wheel.x || wheel.y) wheelFrame = requestAnimationFrame(flushWheel);
}
canvas.addEventListener('wheel', event => {
  if (!live) return;
  event.preventDefault();
  const d = wheelPixels(event);
  wheel = { x: wheel.x + d.x, y: wheel.y + d.y };
  if (!wheelFrame) wheelFrame = requestAnimationFrame(flushWheel);
}, { passive: false });

// Windows' pointer is the browser's own pointer, a CSS cursor from a blob:
// URL (the only image source the page's policy allows), so it moves with the
// hand at once.
let pointer = null;
function showPointer() {
  if (!pointer) return;
  hand?.shape(pointer);
  const shown = canvas.getBoundingClientRect().width / Math.max(1, canvas.width);
  canvas.style.cursor = `url("${pointer.url}") ${Math.round(pointer.x)} ${Math.round(pointer.y)}, default`;
  canvas.style.cursor = pointerCursor(pointer.url, pointer.x, pointer.y, shown);
}
function dropPointer(style) {
  if (pointer) URL.revokeObjectURL(pointer.url);
  pointer = null;
  canvas.style.cursor = style;
  hand?.shape(null, style);
}
function cursor(kind, data, x, y) {
  if (stopped) return;
  if (kind === 'hidden') { dropPointer('none'); return; }
  const png = kind === 'url' ? pointerPNG(data) : null;
  if (!png || !Number.isFinite(x) || !Number.isFinite(y)) { dropPointer('default'); return; }
  const old = pointer;
  pointer = { url: URL.createObjectURL(new Blob([png], { type: 'image/png' })), x: Math.max(0, x), y: Math.max(0, y) };
  showPointer();
  if (old) URL.revokeObjectURL(old.url);
}

// Under a finger: the pointer and the picture are the page's own there, and
// this is all it tells Windows. Null with a mouse.
const keysDown = codes => codes.map(code => DeviceEvent.keyPressed(scanCode(code)));
const keysUp = codes => [...codes].reverse().map(code => DeviceEvent.keyReleased(scanCode(code)));
const atPoint = p => DeviceEvent.mouseMove(p.x, p.y);
const hand = finger ? touchDesktop({
  session: document.querySelector('.session'), desktop, canvas, live: () => live, scale: () => scale, paste,
  windows: {
    move(p) { pendingMove = p; if (!moveFrame) moveFrame = requestAnimationFrame(flushMove); },
    click(id, p, codes) { dropMove(); send(...keysDown(codes), atPoint(p), DeviceEvent.mouseButtonPressed(id), DeviceEvent.mouseButtonReleased(id), ...keysUp(codes)); },
    press(p) { dropMove(); send(atPoint(p), DeviceEvent.mouseButtonPressed(0)); },
    release(p) { dropMove(); send(atPoint(p), DeviceEvent.mouseButtonReleased(0)); },
    wheel(x, y) { wheel = { x: wheel.x + x, y: wheel.y + y }; if (!wheelFrame) wheelFrame = requestAnimationFrame(flushWheel); },
    // As from a real keyboard: Ctrl+V is the page's paste, and after Ctrl+C the
    // next copy comes to this device.
    tap(codes) {
      const shortcut = codes.length === 2 && codes[0] === 'ControlLeft' ? codes[1] : '';
      if (shortcut === 'KeyV') { void askPaste(); return; }
      if (shortcut === 'KeyC') copyAsked = Date.now();
      send(...keysDown(codes), ...keysUp(codes));
    },
    // Letters as they are, whatever keyboard Windows thinks this is.
    type(text) { if (text && text.isWellFormed()) send(...[...text].flatMap(c => [DeviceEvent.unicodePressed(c), DeviceEvent.unicodeReleased(c)])); },
    down: keyDown, up: keyUp, letGo: releaseAll,
  },
}) : null;
// The keys go to the desktop again, and a phone's keyboard that is up stays up.
const focusKeys = () => { if (!hand?.typing()) desktop.focus({ preventScroll: true }); };

// The picture fits the space the desktop has, a remote pixel at most as many
// screen pixels as the zoom says (one at 100%, fewer on a scaled screen), and
// starts on a whole screen pixel.
function fit() {
  hand?.fit();
  if (!canvas.width || !canvas.height) return;
  $('size').textContent = `${canvas.width} × ${canvas.height}`;
  if (hand) return;
  const factor = Math.min(zoom / 100 / scale, desktop.clientWidth / canvas.width, desktop.clientHeight / canvas.height);
  canvas.style.width = `${canvas.width * factor}px`;
  canvas.style.height = `${canvas.height * factor}px`;
  canvas.style.translate = '';
  const box = canvas.getBoundingClientRect(), ratio = window.devicePixelRatio || 1;
  const snap = edge => (Math.round(edge * ratio) - edge * ratio) / ratio;
  canvas.style.translate = `${snap(box.left)}px ${snap(box.top)}px`;
  showPointer();
}
// Fit asks Windows for exactly the space the desktop has, at its zoom; a fixed
// size is in the screen's own units, like Fit, so it looks the same size at
// any scale.
function requestSize() {
  // The space a phone's keyboard leaves for a while is no size for a desktop.
  if (!live || hand?.covered()) return;
  hand?.settled();
  const [w, h] = scaledSize(...(screen === 'fit' ? fitSpace() : screen.split('x').map(Number)), scale);
  if (!Number.isInteger(w) || !Number.isInteger(h) || `${w}x${h}` === lastAsked) return;
  lastAsked = `${w}x${h}`;
  try { session.resize(w, h, Math.round(scale * 100)); } catch {}
}
const fitSpace = () => hand ? hand.space() : [desktop.clientWidth * 100 / zoom, desktop.clientHeight * 100 / zoom];
// A phone's keyboard takes longer to go than a window to change.
function askSize() { clearTimeout(sizeTimer); if (live) sizeTimer = setTimeout(requestSize, hand ? 800 : 350); }
function showZoom() {
  $('zoom-percent').textContent = `${zoom}%`;
  $('zoom-reset').setAttribute('aria-label', `Zoom ${zoom}%`);
  $('zoom-reset').disabled = !live;
  $('zoom-out').disabled = !live || zoom === zoomSteps[0];
  $('zoom-in').disabled = !live || zoom === zoomSteps.at(-1);
}
// A new zoom shows at once, and Windows gets the size it leaves; the account
// keeps it once the steps settle, the saves one after another.
let zoomTimer = 0, zoomSaving = Promise.resolve();
function setZoom(next) {
  if (!live || !zoomSteps.includes(next) || next === zoom) return;
  zoom = next; showZoom(); fit(); askSize();
  clearTimeout(zoomTimer);
  zoomTimer = setTimeout(() => {
    zoomSaving = zoomSaving.then(() => saveZoom(zoom)).catch(() => { if (live) $('notice').textContent = 'The zoom was not saved: it lasts until you leave this page.'; });
  }, 700);
}
const stepZoom = by => setZoom(zoomSteps[Math.min(zoomSteps.length - 1, Math.max(0, zoomSteps.indexOf(zoom) + by))]);
// A click gives the keys back to the desktop; from the keyboard the button
// keeps them, unless it has just reached its end and turned off.
for (const [id, act] of [['zoom-out', () => stepZoom(-1)], ['zoom-in', () => stepZoom(1)], ['zoom-reset', () => setZoom(100)]]) {
  $(id).addEventListener('click', event => { act(); if (event.detail > 0 || $(id).disabled) focusKeys(); });
}
showZoom();
new ResizeObserver(() => { fit(); askSize(); }).observe(desktop);
new MutationObserver(fit).observe(canvas, { attributes: true, attributeFilter: ['width', 'height'] });

// Copy: what Windows copies waits here, and reaches this computer's clipboard
// only on the person's own Copy, or their Ctrl+C on the desktop. No timer
// reads or writes the clipboard.
let remoteText = '', generation = 0;
const valid = text => typeof text === 'string' && text.isWellFormed() && !text.includes('\0') && inspectPaste(text).allowed;
const closeDialog = id => { if ($(id).open) $(id).close(); };
function remoteCopied(data) {
  try {
    if (!live) return;
    let text = null;
    for (const item of data.items()) {
      try { if (text === null && item.mimeType() === 'text/plain' && typeof item.value() === 'string') text = item.value(); } finally { item.free(); }
    }
    if (text === null) return;
    if (!valid(text)) { $('notice').textContent = 'Text copied on the remote is over 32 KiB, so it was not passed here.'; return; }
    remoteText = text;
    $('copy').disabled = !remoteText;
    if (remoteText) $('copy').dataset.new = ''; else delete $('copy').dataset.new;
    if (remoteText && Date.now() - copyAsked < 5000) { copyAsked = 0; void copy(true); }
  } finally {
    data.free();
  }
}
// asked: the person's own Ctrl+C on the desktop, not a click. If the browser
// does not let that write the clipboard, the dot on Copy says the text waits.
async function copy(asked = false) {
  if (!live || !remoteText) return;
  const epoch = generation, text = remoteText;
  try {
    await navigator.clipboard.writeText(text);
    if (live && epoch === generation) { delete $('copy').dataset.new; $('notice').textContent = asked ? 'Copied to this computer too.' : 'Copied from the remote.'; }
  } catch {
    if (asked || !live || epoch !== generation) return;
    delete $('copy').dataset.new;
    $('remote-text').value = text; $('copy-panel').showModal(); $('remote-text').focus(); $('remote-text').select();
    $('notice').textContent = 'No clipboard permission. Select the text and press ' + (mac ? '⌘C.' : 'Ctrl+C.');
  }
}

// Paste: the person's own text. One line goes at once; several lines, or
// hidden characters, are shown first. It reaches Windows' clipboard, then the
// remote's own Ctrl+V pastes it; no Enter is added. Pastes are paced.
const pastes = pastePacer();
let answered = null;
function formatListAnswered(ok) { answered?.(ok === true ? 'taken' : 'refused'); answered = null; }
async function deliver(text) {
  if (!live) return;
  text = windowsLines(text);
  if (!valid(text)) { $('notice').textContent = 'The text was not sent: too large or not valid Unicode.'; return; }
  if (!pastes()) { $('notice').textContent = 'Paste skipped: one at a time, please.'; return; }
  releaseAll();
  const epoch = generation;
  const accepted = new Promise(resolve => { answered = resolve; setTimeout(() => resolve('silent'), pasteWait); });
  const data = new ClipboardData();
  try {
    data.addText('text/plain', text);
    await session.onClipboardPaste(data);
  } catch {
    answered = null;
    if (live) $('notice').textContent = 'The text could not be pasted.';
    return;
  } finally {
    data.free();
  }
  // Windows has to take the text before its Ctrl+V asks for it.
  const answer = await accepted;
  if (answer !== 'taken') { if (live && epoch === generation) $('notice').textContent = pasteNotice(answer); return; }
  if (!live || epoch !== generation) return;
  send(...ctrlV.map(DeviceEvent.keyPressed), ...[...ctrlV].reverse().map(DeviceEvent.keyReleased));
  focusKeys();
}
function review(text) {
  if (!live) return;
  $('paste-text').value = text;
  $('paste-preview').textContent = text ? inspectPaste(text).preview : '';
  if (!$('paste-review').open) $('paste-review').showModal();
  (text ? $('paste-send') : $('paste-text')).focus();
}
function paste(text) {
  if (!live) return;
  if (!valid(text)) { $('notice').textContent = 'The text must be at most 32 KiB of valid Unicode.'; return; }
  if (inspectPaste(text).review) review(text); else void deliver(text);
}
async function askPaste() {
  if (!live) return;
  const epoch = generation;
  try {
    const text = await navigator.clipboard.readText();
    if (live && epoch === generation) paste(text);
  } catch {
    if (live && epoch === generation) { review(''); $('notice').textContent = `No clipboard permission. Paste the text into the box${hand ? '' : mac ? ' with ⌘V' : ' with Ctrl+V'}.`; }
  }
}
$('paste').addEventListener('click', () => void askPaste());
$('paste-text').addEventListener('input', () => {
  const check = inspectPaste($('paste-text').value);
  $('paste-preview').textContent = check.allowed ? check.preview : 'The text is over 32 KiB.';
});
$('paste-send').addEventListener('click', () => {
  const text = $('paste-text').value;
  if (!valid(text)) { $('notice').textContent = 'The text was not sent: too large or not valid Unicode.'; return; }
  // Cleared now: the dialog's close event comes later, as a task of its own.
  $('paste-text').value = ''; $('paste-preview').textContent = '';
  closeDialog('paste-review'); void deliver(text);
});
$('paste-review').addEventListener('close', () => { if (!$('paste-review').open) { $('paste-text').value = ''; $('paste-preview').textContent = ''; } });
$('copy-panel').addEventListener('close', () => { if (!$('copy-panel').open) $('remote-text').value = ''; });
$('copy').addEventListener('click', () => void copy());
// Ctrl+V on the desktop.
document.addEventListener('paste', event => {
  if (!live || document.activeElement !== desktop && !hand?.typing()) return;
  event.preventDefault();
  paste(event.clipboardData?.getData('text/plain') ?? '');
});

// Screen size and picture.
const menu = $('screen-menu'), toggle = $('screen');
function closeMenu() { if (!menu.hidden) { menu.hidden = true; toggle.setAttribute('aria-expanded', 'false'); } }
function choose(size) {
  screen = size;
  for (const item of menu.querySelectorAll('[data-size]')) item.setAttribute('aria-checked', String(item.dataset.size === size));
  $('screen-choice').textContent = size === 'fit' ? 'Fit to window' : size.replace('x', ' × ');
  // A fixed size is its own label; Fit shows the size it has now.
  $('size').hidden = size !== 'fit';
  closeMenu(); askSize(); focusKeys();
}
// Only a scaled screen has a picture choice. Windows keeps a session's scale,
// so a new choice is saved with the account and the desktop opens again.
const ratio = () => window.devicePixelRatio || 1;
const shownPicture = () => pictureScale(picture, ratio()) === 1 ? 'smooth' : 'sharp';
function showPicture() {
  $('picture-group').hidden = nearestScale(ratio()) === 1;
  for (const item of menu.querySelectorAll('[data-picture]')) item.setAttribute('aria-checked', String(item.dataset.picture === shownPicture()));
}
async function choosePicture(next) {
  closeMenu();
  if (next === shownPicture()) { focusKeys(); return; }
  try { await savePicture(next); } catch { if (live) $('notice').textContent = 'The picture could not be changed. Try again.'; return; }
  picture = next; showPicture();
  location.reload();
}
toggle.addEventListener('click', () => {
  if (!live) return;
  if (!menu.hidden) { closeMenu(); return; }
  showPicture();
  menu.hidden = false; toggle.setAttribute('aria-expanded', 'true');
  (menu.querySelector('[data-size][aria-checked="true"]') ?? menu.querySelector('[data-size]')).focus();
});
menu.addEventListener('click', event => {
  if (!live) return;
  const item = event.target.closest('[data-size]'), look = event.target.closest('[data-picture]');
  if (event.target.closest('[data-special]')) { closeMenu(); pressSpecial(); }
  else if (item) choose(item.dataset.size);
  else if (look) void choosePicture(look.dataset.picture);
});
menu.addEventListener('keydown', event => {
  const items = [...menu.querySelectorAll('[data-size],[data-picture],[data-special]')].filter(item => item.checkVisibility()), at = items.indexOf(document.activeElement);
  if (event.key === 'Escape') { event.preventDefault(); closeMenu(); toggle.focus(); }
  else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); items[(at + (event.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus(); }
});
document.addEventListener('pointerdown', event => { if (!menu.contains(event.target) && !toggle.contains(event.target)) closeMenu(); });

function pressSpecial() {
  if (!live) return;
  releaseAll();
  send(...ctrlAltDel.map(DeviceEvent.keyPressed), ...[...ctrlAltDel].reverse().map(DeviceEvent.keyReleased));
  focusKeys();
}
$('special').addEventListener('click', pressSpecial);
$('fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) void document.exitFullscreen().catch(() => {});
  else if (live) void enterFullscreen(document.querySelector('.session')).then(focusKeys).catch(() => {});
});
watchFullscreen($('fullscreen'));
$('disconnect').addEventListener('click', () => {
  userEnded = true;
  try { session?.shutdown(); } catch {}
  // Windows answers a shutdown at once; if it does not, the page ends anyway.
  setTimeout(() => void finish(''), 3000);
});

// The end: why, in the gateway's own words when its close said so.
// how: the ending as the page itself saw it, when the gateway's close says
// nothing.
async function finish(fallback, how = null) {
  if (stopped) return;
  const opened = live;
  stopped = true; live = false; generation++;
  clearTimeout(pictureTimer); watch?.stop();
  // The gateway's close can come a moment after IronRDP stops reading.
  // A lost connection brings none.
  if (sockets.size && fallback !== lostMessage) await Promise.race([closeArrived, new Promise(resolve => setTimeout(resolve, 1000))]);
  for (const socket of sockets) socket.close();
  renderer.close();
  // Nothing of the remote screen stays on the page once the session is over.
  canvas.width = 0; canvas.height = 0;
  canvas.style.width = '0'; canvas.style.height = '0';
  // Keys go nowhere now, so the frame that shows where they go is taken off.
  desktop.blur();
  const word = (ending ? closeReason(ending.code, ending.reason) : null) ?? how;
  // The gateway closes a desktop with a code, so one cut off without it lost
  // its connection; so did one the page heard nothing of for too long.
  const lost = !userEnded && (fallback === lostMessage || opened && !word && ending !== null && cutOff(ending));
  const step = userEnded || lost ? 'end' : endWithoutPicture(drewLive, word, again);
  down.clear(); cancelAnimationFrame(moveFrame); cancelAnimationFrame(wheelFrame); clearTimeout(sizeTimer);
  dropPointer('default'); hand?.close();
  closeMenu(); closeDialog('paste-review'); closeDialog('copy-panel');
  remoteText = ''; delete $('copy').dataset.new;
  for (const id of ['paste-text', 'remote-text']) $(id).value = '';
  for (const id of ['screen', 'copy', 'paste', 'special', 'fullscreen', 'disconnect']) $(id).disabled = true;
  showZoom();
  $('status').classList.remove('connected', 'waiting');
  if (step === 'reopen') {
    // Windows gave up a stalled start, and the next desktop gets its picture.
    // Nothing can be pressed meanwhile; leaving the page stops it.
    $('status').textContent = 'Opening again';
    await new Promise(resolve => setTimeout(resolve, reopenWait));
    if (retired) return;
    history.replaceState(null, '', location.pathname + location.search + againMark);
    location.reload();
    return;
  }
  const message = userEnded ? '' : step === 'say' ? noPictureMessage : word === 'identity-changed' ? identityChangedMessage : (word && endingMessage(word)) || (lost ? lostMessage : fallback);
  // The ending always says itself: a word shown before it, such as when
  // access ends or what the clipboard did, is not why the session ended.
  $('notice').textContent = message || 'Session ended.';
  if (document.fullscreenElement) void document.exitFullscreen().catch(() => {});
  $('status').textContent = 'Session ended';
  chrome.end({ asked: userEnded, lost, ours: message === notStarted });
}

const notOpened = 'The desktop could not be opened. Connect again to try once more.';

// H.264 through the browser's own decoder when it has one, offered as in ADR
// 0008's step 2: Windows chooses 4:4:4 or 4:2:0 for the whole screen, where
// its administrator turned H.264 on, and its lossless codecs otherwise.
// Offered alone, the older 4:2:0 mode was never used by Windows Server 2025.
async function video() {
  try {
    if (typeof VideoDecoder !== 'function') return 'off';
    return (await VideoDecoder.isConfigSupported({ codec: 'avc1.640028', optimizeForLatency: true })).supported ? 'avc444' : 'off';
  } catch {
    return 'off';
  }
}

async function begin() {
  opening.made(2);
  // First the module, then the proof: a proof waits half a minute to be used,
  // and on a slow network the module alone can take longer.
  try {
    await init();
    setup('warn');
  } catch {
    void finish(notOpened);
    return;
  }
  if (stopped) return;
  const timer = setTimeout(() => void finish('The desktop did not start within 20 seconds. Connect again to try once more.'), startLimit);
  let proof;
  try {
    proof = await remoteProof();
  } catch (error) {
    clearTimeout(timer);
    void finish(remoteErrorMessage(error));
    return;
  }
  try {
    scale = pictureScale(picture, ratio());
    hand?.fit();
    const [width, height] = scaledSize(...fitSpace(), scale);
    lastAsked = `${width}x${height}`;
    const builder = new SessionBuilder();
    builder.proxyAddress(endpoint);
    // The page's proof travels inside IronRDP's first message, never in the
    // address. The proxy needs no destination, and the page has no account.
    builder.authToken(`${proof.csrf}.${proof.lease}`);
    builder.destination('');
    builder.username('');
    builder.password('');
    builder.renderCanvas(canvas);
    builder.setCursorStyleCallbackContext(null);
    builder.setCursorStyleCallback(cursor);
    builder.remoteClipboardChangedCallback(remoteCopied);
    builder.desktopSize(new DesktopSize(width, height));
    for (const [name, value] of [
      // TLS alone: the proxy makes the sign-in with Windows itself.
      ['enable_credssp', false], ['display_control', true], ['desktop_scale_factor', Math.round(scale * 100)],
      ['color_depth', 32], ['gfx_video', await video()], ['performance_flags', lookFlags],
      ['outbound_message_size_limit', messageLimit], ['format_list_response_callback', formatListAnswered]
    ]) builder.extension(new Extension(name, value));
    if (stopped) return;
    opening.made(3);
    session = await builder.connect();
  } catch {
    clearTimeout(timer);
    void finish(notOpened);
    return;
  }
  clearTimeout(timer);
  if (stopped) { try { session.shutdown(); } catch {} return; }
  live = true;
  watch = watchConnection({
    quiet: () => { $('status').textContent = 'No answer'; $('status').classList.add('waiting'); $('notice').textContent = quietMessage; },
    back: () => { $('status').textContent = waiting ? waitingWords : 'Connected'; $('status').classList.toggle('waiting', waiting); $('notice').textContent = backMessage; },
    lost: () => void finish(lostMessage)
  });
  $('status').textContent = 'Connected'; $('status').classList.remove('waiting'); $('status').classList.add('connected');
  for (const id of ['screen', 'paste', 'special', 'fullscreen', 'disconnect']) $(id).disabled = false;
  showZoom();
  hand?.open();
  fit(); desktop.focus({ preventScroll: true });
  askSize();
  if (hand && !$('notice').textContent) $('notice').textContent = 'One finger moves the pointer and a tap clicks. The screen menu says the rest.';
  opening.made(4); uncover();
  watchPicture(performance.now());
  // A run that completes is Windows ending the session. IronRDP sees that
  // first and the page's socket closes, so the gateway's own word for it may
  // never arrive.
  session.run().then(
    () => void finish(endingMessage('remote-ended'), 'remote-ended'),
    () => void finish(renderer.stats.stuck ? drewNothing : connectionLost)
  );
}

// A picture has arrived: a frame of Windows' graphics pipeline, or a bitmap
// IronRDP drew itself (a server without the pipeline).
function pictured() { return blitted || renderer.stats.frames > 0; }
// The opening screen leaves in the frame the first picture is drawn in. The
// desktop under it is live already, and nothing looks again after that.
function uncover() {
  if (stopped) return;
  if (pictured()) { if (!waiting) drewLive = true; opening.ready(); return; }
  requestAnimationFrame(uncover);
}
// Windows sometimes connects a desktop and does not show it while its session
// manager is stalled (endWithoutPicture). Ending it would not help, so the page
// says it is waiting; Windows ends a stalled one itself within a minute, and
// finish opens it again. Past pictureLimit the page gives up and says so.
// drewLive: a picture was seen while the desktop was open. A desktop that
// draws without a wait is open from its first picture on; after a wait the
// picture has to stand for a moment, as Windows may draw something as it ends.
let waiting = false, drewLive = false;
const waitingWords = 'Waiting for Windows';
const noPictureMessage = 'Windows did not show the desktop. Wait a minute, then connect again.';
function watchPicture(since) {
  pictureTimer = 0;
  if (!live || stopped) return;
  if (pictured()) {
    drewLive = true;
    if (waiting) { waiting = false; $('status').textContent = 'Connected'; $('status').classList.remove('waiting'); }
    return;
  }
  const waited = performance.now() - since;
  if (waited >= pictureLimit) { void finish(noPictureMessage); return; }
  if (!waiting && waited >= pictureWait) {
    waiting = true;
    $('status').textContent = waitingWords; $('status').classList.add('waiting');
    opening.say('Windows is still opening this desktop. This can take up to a minute.');
  }
  pictureTimer = setTimeout(() => watchPicture(since), 500);
}
if (again) $('notice').textContent = 'Windows did not show the desktop at first, so Keybash opened it again.';

window.addEventListener('pagehide', () => {
  retired = true; userEnded = true;
  try { session?.shutdown(); } catch {}
  for (const socket of sockets) socket.close();
  void finish('');
});
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
void nameSession('Keybash');
if (!retired) void begin();
