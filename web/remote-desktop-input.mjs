// The person's keys and pointer as Windows hears them over RDP, for the
// desktop page on IronRDP (ADR 0008, docs/BROWSER-RDP-PAGE.md). Pure
// functions, so node tests cover every rule here.

// KeyboardEvent.code to the scan code Windows' keyboard driver reports: set 1,
// with 0xE0 in the high byte for an extended key, as Windows' own client sends
// it. Physical keys, so the remote's own layout gives the character. A key
// missing here is never sent; nothing is guessed from the character.
const codes = (() => {
  const map = {};
  const run = (names, first) => names.forEach((name, i) => { if (name) map[name] = first + i; });
  run(['Escape', 'Digit1', 'Digit2', 'Digit3', 'Digit4', 'Digit5', 'Digit6', 'Digit7', 'Digit8', 'Digit9', 'Digit0', 'Minus', 'Equal', 'Backspace', 'Tab'], 0x01);
  run(['KeyQ', 'KeyW', 'KeyE', 'KeyR', 'KeyT', 'KeyY', 'KeyU', 'KeyI', 'KeyO', 'KeyP', 'BracketLeft', 'BracketRight', 'Enter', 'ControlLeft'], 0x10);
  run(['KeyA', 'KeyS', 'KeyD', 'KeyF', 'KeyG', 'KeyH', 'KeyJ', 'KeyK', 'KeyL', 'Semicolon', 'Quote', 'Backquote', 'ShiftLeft', 'Backslash'], 0x1e);
  run(['KeyZ', 'KeyX', 'KeyC', 'KeyV', 'KeyB', 'KeyN', 'KeyM', 'Comma', 'Period', 'Slash', 'ShiftRight', 'NumpadMultiply', 'AltLeft', 'Space', 'CapsLock'], 0x2c);
  run(['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'F9', 'F10'], 0x3b);
  run(['ScrollLock', 'Numpad7', 'Numpad8', 'Numpad9', 'NumpadSubtract', 'Numpad4', 'Numpad5', 'Numpad6', 'NumpadAdd', 'Numpad1', 'Numpad2', 'Numpad3', 'Numpad0', 'NumpadDecimal'], 0x46);
  run(['IntlBackslash', 'F11', 'F12', 'NumpadEqual'], 0x56);
  run(['F13', 'F14', 'F15', 'F16', 'F17', 'F18', 'F19', 'F20', 'F21', 'F22', 'F23'], 0x64);
  Object.assign(map, {
    KanaMode: 0x70, Lang2: 0x71, Lang1: 0x72, IntlRo: 0x73, F24: 0x76, Lang4: 0x77, Lang3: 0x78,
    Convert: 0x79, NonConvert: 0x7b, IntlYen: 0x7d, NumpadComma: 0x7e,
    // Extended keys.
    MediaTrackPrevious: 0xe010, MediaTrackNext: 0xe019, NumpadEnter: 0xe01c, ControlRight: 0xe01d,
    AudioVolumeMute: 0xe020, VolumeMute: 0xe020, LaunchApp2: 0xe021, MediaPlayPause: 0xe022, MediaStop: 0xe024,
    AudioVolumeDown: 0xe02e, VolumeDown: 0xe02e, AudioVolumeUp: 0xe030, VolumeUp: 0xe030, BrowserHome: 0xe032,
    NumpadDivide: 0xe035, PrintScreen: 0xe037, AltRight: 0xe038,
    // NumLock is extended in what Windows reports; Pause has no single scan
    // code (E1 1D 45), so it goes as Ctrl+Break's, as IronRDP's own client does.
    NumLock: 0xe045, Pause: 0xe046,
    Home: 0xe047, ArrowUp: 0xe048, PageUp: 0xe049, ArrowLeft: 0xe04b, ArrowRight: 0xe04d, End: 0xe04f,
    ArrowDown: 0xe050, PageDown: 0xe051, Insert: 0xe052, Delete: 0xe053,
    MetaLeft: 0xe05b, OSLeft: 0xe05b, MetaRight: 0xe05c, OSRight: 0xe05c, ContextMenu: 0xe05d,
    Power: 0xe05e, Sleep: 0xe05f, WakeUp: 0xe063,
    BrowserSearch: 0xe065, BrowserFavorites: 0xe066, BrowserRefresh: 0xe067, BrowserStop: 0xe068,
    BrowserForward: 0xe069, BrowserBack: 0xe06a, LaunchApp1: 0xe06b, LaunchMail: 0xe06c, MediaSelect: 0xe06d
  });
  return Object.freeze(map);
})();

export function scanCode(code) {
  return typeof code === 'string' && Object.hasOwn(codes, code) ? codes[code] : null;
}

// Keys whose state the browser keeps: a held one repeats, but Windows needs
// only the first press. Lock keys are also told to Windows as their state.
const held = new Set(['ShiftLeft', 'ShiftRight', 'ControlLeft', 'ControlRight', 'AltLeft', 'AltRight', 'MetaLeft', 'MetaRight', 'OSLeft', 'OSRight', 'CapsLock', 'NumLock', 'ScrollLock', 'KanaMode']);
export function sendsRepeat(code) {
  return !held.has(code);
}

// Shift, Ctrl, Alt and the Windows key as each event says they are, against
// what Windows was told (held: the codes pressed there). A modifier held when
// the desktop got focus, or carried by an event with no press of its own, is
// pressed first; one let go elsewhere is let go. The event's own modifier key
// is left to the event.
// AltGr, which types @ or € on many keyboards, is Ctrl and Alt to Windows, and
// browsers then say that neither is held: so with AltGr down, what is pressed
// of those two stays, and AltGr is pressed if it is not.
const modifiers = [
  ['shiftKey', ['ShiftLeft', 'ShiftRight']], ['ctrlKey', ['ControlLeft', 'ControlRight']],
  ['altKey', ['AltLeft', 'AltRight']], ['metaKey', ['MetaLeft', 'MetaRight', 'OSLeft', 'OSRight']]
];
export function modifierChanges(event, held) {
  const press = [], release = [], altGr = event.getModifierState?.('AltGraph') === true;
  for (const [flag, codes] of modifiers) {
    if (codes.includes(event.code)) continue;
    if (altGr && flag === 'ctrlKey') continue;
    if (altGr && flag === 'altKey') { if (!codes.some(code => held.has(code))) press.push('AltRight'); continue; }
    const down = codes.filter(code => held.has(code));
    if (event[flag] === true && down.length === 0) press.push(codes[0]);
    else if (event[flag] === false) release.push(...down);
  }
  return { press, release };
}

// A Mac's keyboard (an iPad's too). ⌘ with one of these letters is Ctrl with it
// on Windows, as in Microsoft's own client for the Mac, and with any other key
// it is the Windows key. V is missing: ⌘V is the browser's own paste. The
// letter counts, not its place: the keyboards of two languages differ there.
export const onMac = platform => typeof platform === 'string' && /^(?:Mac|iP)/.test(platform);
export const isCommand = code => ['MetaLeft', 'MetaRight', 'OSLeft', 'OSRight'].includes(code);
const commandLetters = new Set(['a', 'c', 'f', 'x', 'z']);
// What Windows is told around a key pressed with ⌘: the codes let go and pressed
// before it, and the one let go after it. A Mac's browser never says that such a
// key came up, so the page lets go of it at once.
export function commandChanges(event, held) {
  const letter = commandLetters.has(String(event.key).toLowerCase()) && !event.ctrlKey && !event.altKey;
  const { press, release } = modifierChanges({ ...withoutCommand(event), metaKey: !letter, ctrlKey: letter || event.ctrlKey }, held);
  return { press, release, after: letter ? press.filter(code => code === 'ControlLeft') : [] };
}
// The event with nothing said of ⌘, for what only carries it.
export function withoutCommand(event) {
  const { code, shiftKey, ctrlKey, altKey } = event;
  return { code, shiftKey, ctrlKey, altKey, getModifierState: name => event.getModifierState?.(name) === true };
}

// Ctrl+Alt+Del and Ctrl+V, as Windows' own client sends them.
export const ctrlAltDel = [0x1d, 0x38, 0xe053];
export const ctrlV = [0x1d, 0x2f];

// The mouse buttons IronRDP knows, by the browser's number: left, middle,
// right, back, forward. Any other is not sent: IronRDP would take it as left.
export function mouseButton(button) {
  return Number.isInteger(button) && button >= 0 && button <= 4 ? button : null;
}

// Where the pointer is on the desktop, in its own pixels: the canvas is shown
// at a CSS size of its own, and the edges are clamped.
export function desktopPoint(clientX, clientY, rect, width, height) {
  if (!(rect?.width > 0 && rect?.height > 0 && width > 0 && height > 0)) return null;
  const clamp = (v, most) => Math.max(0, Math.min(most, Math.floor(v)));
  return {
    x: clamp((clientX - rect.left) * width / rect.width, width - 1),
    y: clamp((clientY - rect.top) * height / rect.height, height - 1)
  };
}

// A wheel event in Windows' own wheel units, which IronRDP's pixel unit passes
// on unchanged. One notch is 120 units (WHEEL_DELTA) for three lines. Chrome
// and Edge give a notch, and a touchpad's same travel, as 100 pixels, so a
// pixel is 1.2 units and Windows gets what it would have got locally, as from
// mstsc. A line is 40 units, and a page IronRDP's 38 lines. Windows' signs:
// up and right are positive.
export const wheelUnits = Object.freeze({ pixel: 1.2, line: 40, page: 38 * 40 });
export function wheelPixels(event) {
  const scale = event.deltaMode === 1 ? wheelUnits.line : event.deltaMode === 2 ? wheelUnits.page : wheelUnits.pixel;
  const finite = v => Number.isFinite(v) ? v : 0;
  return { x: finite(event.deltaX) * scale, y: -finite(event.deltaY) * scale };
}

// What one message says of the wheel: RDP carries at most 255 units (120 is
// one notch). The rest waits for the next frame, at most four messages'
// worth, so a fling does not scroll on long after the hand stopped.
export function wheelStep(amount) {
  const step = Math.trunc(Math.max(-255, Math.min(255, Number.isFinite(amount) ? amount : 0)));
  return { step, rest: Math.max(-1020, Math.min(1020, (Number.isFinite(amount) ? amount : 0) - step)) };
}

// Windows' pointer image arrives as a data: URL of a PNG. The page's policy
// allows images from blob: URLs only, so the bytes are taken out here, and
// nothing but a PNG of a pointer's size is accepted.
export const maxPointerBytes = 512 * 1024;
export function pointerPNG(url) {
  const prefix = 'data:image/png;base64,';
  if (typeof url !== 'string' || !url.startsWith(prefix) || url.length > prefix.length + Math.ceil(maxPointerBytes / 3) * 4) return null;
  let binary;
  try { binary = atob(url.slice(prefix.length)); } catch { return null; }
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  const signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  return bytes.length > signature.length && signature.every((b, i) => bytes[i] === b) ? bytes : null;
}

// Why the gateway ended a desktop: its close code names the reason, and the
// close text must be that reason's own word. Anything else says nothing.
const reasons = new Map([
  [4001, 'idle'], [4002, 'expired'], [4003, 'signed-out'], [4004, 'access-changed'], [4005, 'credentials'],
  [4006, 'account'], [4007, 'taken-over'], [4008, 'remote-ended'], [4009, 'unreachable'], [4010, 'not-responding'],
  [4011, 'refused'], [4013, 'unrecorded'], [4014, 'admin-ended'], [4015, 'blocked'], [4016, 'access-ended'], [4020, 'identity-changed'], [4021, 'not-started']
]);
export function closeReason(code, text) {
  const word = reasons.get(code);
  return word && text === word ? word : null;
}
