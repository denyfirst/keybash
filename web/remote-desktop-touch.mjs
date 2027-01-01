// A desktop under a finger. Windows' buttons are small and a finger covers
// them, so the whole screen is a touchpad: the finger moves a pointer the page
// draws, and a tap clicks where that pointer is, never where the finger is. A
// pinch makes the picture larger here alone; Windows is not asked for anything.
// The phone's own keyboard types, under a row of the keys it does not have.
//
// This is for a page whose main pointer is a finger. With a mouse none of it
// runs, and the desktop is as it was.
import { keyRow, keepInSight } from './phone.mjs';
import { inspectPaste } from './paste.mjs';

// ---- the space a desktop gets on a phone ----

// Windows' own windows need more room than a phone's screen has points, so the
// desktop is asked for larger, in the screen's shape: 640 on its shorter side,
// and at most twice the screen, where its text can still be read.
const shortSide = 640, mostRoom = 2;
export function roomFor(width, height) {
  const short = Math.min(width, height), more = short > 0 ? Math.min(mostRoom, Math.max(1, shortSide / short)) : 1;
  return [width * more, height * more];
}

// ---- the picture, moved and made larger on the page ----

// k: points of the screen for one of the desktop's pixels. The picture never
// leaves a gap it could fill, and stands in the middle where it is smaller.
const placed = (at, size, room) => size <= room ? (room - size) / 2 : Math.min(0, Math.max(room - size, at));
export function placeView({ k, x, y }, desktop, room) {
  return { k, x: placed(x, desktop.width * k, room.width), y: placed(y, desktop.height * k, room.height) };
}
// Moved just so far that the pointer is in sight, with some room around it.
const rim = size => Math.min(48, size / 4);
export function followPointer(view, pointer, desktop, room) {
  const shift = (at, size) => at < rim(size) ? rim(size) - at : at > size - rim(size) ? size - rim(size) - at : 0;
  return placeView({ k: view.k, x: view.x + shift(view.x + pointer.x * view.k, room.width), y: view.y + shift(view.y + pointer.y * view.k, room.height) }, desktop, room);
}
// What was between the fingers stays between them.
export function pinchView(view, by, at, moved, desktop, room, least, most) {
  const k = Math.min(most, Math.max(least, view.k * by)), by2 = k / view.k;
  return placeView({ k, x: at.x + moved.x - (at.x - view.x) * by2, y: at.y + moved.y - (at.y - view.y) * by2 }, desktop, room);
}
// The pointer, kept on the desktop, and in what is seen of it: so far inside
// that the picture need not follow it.
export function pointerWithin(pointer, view, desktop, room) {
  const keep = (at, size, from, space) => {
    const first = from < 0 ? (rim(space) - from) / view.k : 0, last = from + size * view.k > space ? (space - rim(space) - from) / view.k : size - 1;
    return Math.min(Math.max(at, first), last);
  };
  return { x: keep(pointer.x, desktop.width, view.x, room.width), y: keep(pointer.y, desktop.height, view.y, room.height) };
}

// A slow finger is exact: the pointer goes as far as it does. A quick one
// carries the pointer further, as a touchpad does.
export function pointerGain(distance, ms) {
  const speed = ms > 0 ? distance / ms : 0;
  return 1 + Math.min(1.6, Math.max(0, speed - 0.3) * 1.2);
}

// Two fingers' way, in Windows' wheel units: the page goes with them. A notch
// is 120 units and three lines, about 54 of the desktop's pixels at 100%.
export function wheelFor(way, k) {
  return k > 0 ? way / k / 54 * 120 : 0;
}

// ---- what fingers mean ----

// slop: how far a finger may slide and still be a tap. tapTime: the longest
// tap. againTime: how soon a second one belongs to the first. holdTime: how
// long that second one rests to take hold of what is under the pointer; one
// that moves sooner only moves the pointer, and nothing is dragged by mistake.
// Windows takes two presses within half a second for a double click, which on
// a title bar makes the window large; so a hold presses only after that.
const slop = 8, tapTime = 300, againTime = 300, holdTime = 220, apart = 520, rightTime = 400;
export function touchpad(act, { now = () => performance.now(), wait = (f, ms) => setTimeout(f, ms), stop = id => clearTimeout(id) } = {}) {
  const fingers = new Map();
  let kind = '', start = null, last = null, lifted = -Infinity, pressed = -Infinity, timer = 0, holding = false, owed = [];
  const click = id => { pressed = now(); act.click(id); };
  const rest = () => { stop(timer); timer = 0; };
  const two = () => { const [a, b] = [...fingers.values()]; return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, far: Math.hypot(a.x - b.x, a.y - b.y) }; };
  function press() {
    timer = 0; holding = true; act.press();
    for (const way of owed) act.move(...way);
    owed = [];
  }
  function hold() {
    rest(); kind = 'drag'; owed = [];
    const early = pressed + apart - now();
    if (early > 0) timer = wait(press, early); else press();
  }
  return {
    down(id, x, y) {
      fingers.set(id, { x, y });
      if (fingers.size === 1) {
        start = { x, y, t: now() }; last = { x, y, t: start.t }; rest();
        kind = start.t - lifted < againTime ? 'again' : 'one';
        if (kind === 'again') timer = wait(hold, holdTime);
      } else if (kind === 'drag') {
        // Another finger does not let go of what the first one holds.
      } else if (fingers.size === 2 && kind !== 'spent') {
        rest(); kind = kind === 'move' ? 'pair' : 'two'; start = { ...two(), t: start.t }; last = start;
      } else { rest(); kind = 'spent'; }
    },
    move(id, x, y) {
      const finger = fingers.get(id);
      if (!finger) return;
      const dx = x - finger.x, dy = y - finger.y;
      finger.x = x; finger.y = y;
      if (kind === 'one' || kind === 'again') {
        if (Math.hypot(x - start.x, y - start.y) <= slop) return;
        rest(); kind = 'move'; last.t = now();
      } else if (kind === 'move' || kind === 'drag') {
        if (id !== fingers.keys().next().value) return;
        const t = now(), way = [dx, dy, t - last.t];
        last.t = t;
        if (kind === 'drag' && !holding) owed.push(way); else act.move(...way);
      } else if (fingers.size === 2 && ['two', 'pair', 'pinch', 'scroll'].includes(kind)) {
        const at = two();
        if (kind === 'two' || kind === 'pair') {
          const spread = Math.abs(at.far - start.far), way = Math.hypot(at.x - start.x, at.y - start.y);
          if (spread > 2.5 * slop && spread > way) kind = 'pinch'; else if (way > 1.25 * slop) kind = 'scroll'; else return;
          last = at;
          return;
        }
        if (kind === 'pinch' && last.far > 0) act.pinch(at.far / last.far, { x: last.x, y: last.y }, { x: at.x - last.x, y: at.y - last.y });
        else if (kind === 'scroll') act.scroll(at.x - last.x, at.y - last.y);
        last = at;
      }
    },
    up(id) {
      if (!fingers.delete(id)) return;
      const t = now();
      if (kind === 'drag') {
        if (fingers.size) return;
        rest(); lifted = -Infinity;
        // Let go before it took hold: the second tap of two, with a slip.
        if (holding) act.release(); else click('left');
        holding = false; owed = [];
      } else if (kind === 'one' || kind === 'again') {
        rest();
        if (t - start.t <= tapTime) { click('left'); lifted = t; }
      } else if (kind === 'two') {
        if (fingers.size) return;
        if (t - start.t <= rightTime) click('right');
      } else if (fingers.size) { kind = 'spent'; return; }
      if (kind === 'pinch' || kind === 'spent') act.settle?.();
      if (!fingers.size) kind = '';
    },
    // The browser, or the end of the session, took the fingers away.
    cancel() {
      rest(); fingers.clear(); kind = ''; owed = []; lifted = -Infinity;
      if (holding) { holding = false; act.release(); }
    }
  };
}

// ---- what the phone's keyboard typed ----

// A phone's keyboard gives no keys, only what its field holds now: a word may
// still change as it is finished or corrected. What is no longer there is taken
// back with Backspace, and the rest is typed.
//
// The field is never empty, or a Backspace would change nothing in it: it
// begins with filler, which nobody typed. A keyboard that deletes by words
// takes that for one, so a change that reaches into it is one Backspace there.
export const filler = '_'.repeat(64);
export function typedChange(before, after) {
  const a = [...before], b = [...after];
  let same = 0, tail = 0;
  while (same < a.length && same < b.length && a[same] === b[same]) same++;
  if (same >= filler.length) return { back: a.length - same, text: b.slice(same).join('') };
  while (tail < Math.min(a.length, b.length) - same && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  return { back: Math.min(a.length - same - tail, Math.max(0, a.length - filler.length) + 1), text: b.slice(same, b.length - tail).join('') };
}

// What the keyboard gave at once is a paste when no one typed it: several lines
// or hidden characters, as the review counts them, or more than a spoken
// sentence. It is asked about as a paste is, and never presses Enter. The
// joiners of a word or an emoji are its own letters.
export function pastedText(text) {
  return [...text].length > 1 && inspectPaste(text.replace(/[\u200c\u200d\ufe0f]/g, '')).review || text.length > 500;
}

// The key a letter or a digit is on, for Ctrl and Alt with it: Windows knows
// those by the key, not by the letter.
const marks = { ' ': 'Space', '\n': 'Enter', '-': 'Minus', '=': 'Equal', '[': 'BracketLeft', ']': 'BracketRight', ';': 'Semicolon', "'": 'Quote', '`': 'Backquote', '\\': 'Backslash', ',': 'Comma', '.': 'Period', '/': 'Slash' };
export function keyOf(letter) {
  if (/^[a-z]$/i.test(letter)) return `Key${letter.toUpperCase()}`;
  if (/^[0-9]$/.test(letter)) return `Digit${letter}`;
  return Object.hasOwn(marks, letter) ? marks[letter] : null;
}

// ---- the page under a finger ----

// How much a picture is ever made larger: three points of the screen for one of
// Windows' own pixels at 100%.
const mostZoom = 3;
// A keyboard that is put away gives back more than this; its other panels do not.
const keyboardGone = 120;
const latches = ['ControlLeft', 'AltLeft', 'MetaLeft'];
// Keys a phone's keyboard may name without saying where they are.
const named = new Set(['Enter', 'Backspace', 'Tab', 'Escape', 'Delete', 'Home', 'End', 'PageUp', 'PageDown', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown']);

// windows: what the page may tell Windows, each as one message.
//   move(point), click(button, point, codes) (with those keys held),
//   press(point), release(point),
//   wheel(x, y), tap(codes) (pressed in order, let go in reverse), type(text),
//   down(event) and up(event) for a real keyboard's key, letGo()
// live() says whether a desktop is open, scale() Windows' scale, paste(text)
// what the Paste button does with a text.
export function touchDesktop({ session, desktop, canvas, windows, live, scale, paste }) {
  const $ = id => document.getElementById(id);
  const field = $('typing'), keyboard = $('keyboard'), row = session.querySelector('.keys');
  const spot = desktop.querySelector('.touch-pointer'), image = spot.querySelector('img'), arrow = spot.querySelector('svg');
  let room = { width: 0, height: 0 }, full = room, view = { k: 0, x: 0, y: 0 }, whole = true, size = { width: 0, height: 0 };
  let pointer = null, hidden = false, mouse = false;
  const typing = () => document.activeElement === field;
  // A keyboard is up, or may be: for the desktop, or for a text in a dialog.
  const covered = () => typing() || document.querySelector('dialog[open]') !== null;
  const point = () => ({ x: Math.floor(pointer.x), y: Math.floor(pointer.y) });

  // ---- the picture ----
  // The smallest it gets: all of the desktop, in the space there is without the
  // keyboard. What the keyboard covers is moved into sight, not made smaller.
  const least = () => Math.min(1 / scale(), full.width / size.width, full.height / size.height);
  function draw() {
    if (!size.width || !pointer) return;
    const ratio = globalThis.devicePixelRatio || 1, snap = at => Math.round(at * ratio) / ratio;
    canvas.style.transform = `translate(${snap(view.x)}px, ${snap(view.y)}px) scale(${view.k})`;
    spot.style.transform = `translate(${view.x + (Math.floor(pointer.x) + 0.5) * view.k}px, ${view.y + (Math.floor(pointer.y) + 0.5) * view.k}px)`;
    spot.hidden = hidden || mouse || !live();
  }
  // A new size of the desktop, or of the space it has.
  function fit() {
    const last = room;
    room = { width: desktop.clientWidth, height: desktop.clientHeight };
    if (room.width !== full.width) full = { width: room.width, height: covered() ? Infinity : room.height };
    else if (room.height > full.height) full = { ...room };
    if (typing()) {
      lowest = room.width === last.width ? Math.min(lowest, room.height) : room.height;
      // The keyboard was put away by the phone's own Back, and the field does
      // not hear of it: nothing types now.
      if (room.height > lowest + keyboardGone) field.blur();
    }
    if (!canvas.width || !canvas.height) return;
    const old = size;
    size = { width: canvas.width, height: canvas.height };
    pointer = pointer && old.width ? { x: pointer.x * size.width / old.width, y: pointer.y * size.height / old.height } : { x: size.width / 2, y: size.height / 2 };
    const k = least();
    if (whole || view.k <= k) { whole = true; view = { k, x: view.x, y: view.y }; }
    view = followPointer(view, pointer, size, room);
    draw();
  }
  // Once nothing has changed for a moment: the space is what it is, also where
  // it became smaller, unless the keyboard is what took it.
  function settled() {
    if (covered() || room.width === full.width && room.height === full.height) return;
    full = { ...room }; fit();
  }

  // ---- fingers ----
  const unit = () => view.k * scale();
  function go(next) {
    pointer = { x: Math.min(Math.max(next.x, 0), size.width - 1), y: Math.min(Math.max(next.y, 0), size.height - 1) };
    view = followPointer(view, pointer, size, room);
    draw(); windows.move(point());
  }
  const pad = touchpad({
    move(dx, dy, ms) {
      const by = pointerGain(Math.hypot(dx, dy), ms) / view.k;
      go({ x: pointer.x + dx * by, y: pointer.y + dy * by });
    },
    click: button => windows.click(button === 'left' ? 0 : 2, point(), taken()),
    press() { spot.dataset.held = ''; try { navigator.vibrate?.(12); } catch {} windows.press(point()); },
    release() { delete spot.dataset.held; windows.release(point()); },
    scroll: (dx, dy) => windows.wheel(-wheelFor(dx, unit()), wheelFor(dy, unit())),
    pinch(by, at, moved) {
      const small = least();
      view = pinchView(view, by, at, moved, size, room, small, Math.max(small, mostZoom / scale()));
      whole = view.k <= small; draw();
    },
    // The pointer comes along to what the fingers left in sight.
    settle() {
      const seen = pointerWithin(pointer, view, size, room);
      if (seen.x !== pointer.x || seen.y !== pointer.y) go(seen);
    },
  });
  const at = event => { const box = desktop.getBoundingClientRect(); return [event.clientX - box.left, event.clientY - box.top]; };
  const touches = event => event.pointerType === 'touch';
  desktop.addEventListener('pointerdown', event => {
    if (!touches(event) || !live() || !size.width) return;
    // No mouse events after it, and no focus taken: the keyboard stays up.
    event.preventDefault();
    if (!typing()) desktop.focus({ preventScroll: true });
    if (mouse) { mouse = false; draw(); }
    pad.down(event.pointerId, ...at(event));
  });
  desktop.addEventListener('pointermove', event => {
    if (touches(event)) { if (live() && size.width) pad.move(event.pointerId, ...at(event)); return; }
    // A mouse or a pen points for itself, and the finger goes on from there.
    if (!size.width) return;
    const [x, y] = at(event);
    pointer = { x: Math.min(Math.max((x - view.x) / view.k, 0), size.width - 1), y: Math.min(Math.max((y - view.y) / view.k, 0), size.height - 1) };
    if (!mouse) { mouse = true; draw(); }
  });
  desktop.addEventListener('pointerup', event => { if (touches(event) && live()) pad.up(event.pointerId); });
  desktop.addEventListener('pointercancel', event => { if (touches(event)) pad.cancel(); });
  desktop.addEventListener('contextmenu', event => event.preventDefault());
  addEventListener('blur', () => pad.cancel());

  // ---- keys ----
  const held = new Set();
  let before = filler, lowest = Infinity, word = false;
  const hold = (code, on) => {
    if (on) held.add(code); else held.delete(code);
    row.querySelector(`[data-key=${code}]`).setAttribute('aria-pressed', String(on));
  };
  const taken = () => { const codes = latches.filter(code => held.has(code)); for (const code of codes) hold(code, false); return codes; };
  const empty = () => { field.value = before = filler; field.setSelectionRange(filler.length, filler.length); };
  function press(code) {
    if (!live()) return;
    if (latches.includes(code)) {
      // Windows' own key does something by itself: it opens the Start menu. The
      // others wait, lit, for the key that goes with them.
      if (code === 'MetaLeft' && !held.has(code)) windows.tap([...taken(), code]); else hold(code, !held.has(code));
      return;
    }
    windows.tap([...taken(), code]);
  }
  function type(text) {
    if (pastedText(text)) { taken(); paste(text); return; }
    if (held.size) {
      const [first] = text, code = keyOf(first);
      // A letter that is on no key has no shortcut: it is typed as it is.
      const codes = taken();
      // What the field holds of it is not on the remote, so it starts again.
      if (code) { windows.tap([...codes, ...(/[A-Z]/.test(first) ? ['ShiftLeft'] : []), code]); text = text.slice(first.length); if (!text) empty(); }
    }
    for (const part of text.split(/([\n\t])/)) {
      if (part === '\n') { windows.tap(['Enter']); empty(); }
      else if (part === '\t') windows.tap(['Tab']);
      // A keyboard types no control characters.
      else if (part) windows.type(part.replace(/\p{Cc}/gu, ''));
    }
  }
  const keys = keyRow(row, {
    press, repeats: name => name.startsWith('Arrow'), state: () => null,
    rests: name => { if (name !== 'MetaLeft' || !live()) return false; hold(name, true); return true; },
  });
  field.addEventListener('input', event => {
    const { back, text } = typedChange(before, field.value);
    before = field.value;
    if (live()) {
      for (let i = 0; i < back; i++) windows.tap([...taken(), 'Backspace']);
      if (text) type(text);
    }
    // While a word is being written, the keyboard has its place in the field.
    if (!event.isComposing && (!before.startsWith(filler) || before.length > 4 * filler.length)) empty();
  });
  field.addEventListener('compositionstart', () => { word = true; });
  field.addEventListener('compositionend', () => { word = false; if (!before.startsWith(filler) || before.length > 4 * filler.length) queueMicrotask(empty); });
  // The place to type is always the end, whatever moved it.
  document.addEventListener('selectionchange', () => {
    if (typing() && !word && field.selectionStart === field.selectionEnd && field.selectionEnd < field.value.length) field.setSelectionRange(field.value.length, field.value.length);
  });
  field.addEventListener('keydown', event => {
    if (event.isComposing || event.keyCode === 229 || !live()) return;
    const alone = ['Shift', 'Control', 'Alt', 'Meta', 'AltGraph'].includes(event.key);
    const letter = [...event.key].length === 1 && (!(event.ctrlKey || event.altKey || event.metaKey) || event.getModifierState('AltGraph'));
    // A letter comes as text, by the keyboard's own language; a modifier goes
    // with the key it is held for.
    if (alone || letter) return;
    if (event.code) { windows.down(event); return; }
    if (named.has(event.key)) { event.preventDefault(); press(event.key); if (event.key === 'Enter') empty(); }
  });
  field.addEventListener('keyup', event => { if (event.code && live()) windows.up(event); });
  field.addEventListener('focus', () => {
    empty(); lowest = room.height;
    session.classList.add('typing'); keyboard.setAttribute('aria-pressed', 'true');
  });
  field.addEventListener('blur', () => {
    session.classList.remove('typing'); keyboard.setAttribute('aria-pressed', 'false');
    taken(); word = false; field.value = before = filler;
    windows.letGo();
  });
  // The bar's buttons leave the keys where they are, so that Copy and Paste do
  // not put the keyboard away.
  session.querySelector('.tools').addEventListener('mousedown', event => event.preventDefault());
  keyboard.addEventListener('click', () => {
    if (typing()) { field.blur(); desktop.focus({ preventScroll: true }); } else if (live()) field.focus({ preventScroll: true });
  });
  keepInSight(session);

  return {
    fit, settled, typing, covered,
    // The space Windows is asked for, in points at 100%.
    space: () => roomFor(full.width, full.height),
    // Windows' pointer: its picture and the pixel in it that points. None is
    // Windows' own arrow, or nothing where a program hides it.
    shape(shown, none) {
      hidden = !shown && none === 'none';
      const hot = shown ?? { x: 0.5, y: 0.8 }, by = shown ? 1 / scale() : 1;
      if (shown) image.src = shown.url; else image.removeAttribute('src');
      image.hidden = !shown; arrow.toggleAttribute('hidden', Boolean(shown));
      (shown ? image : arrow).style.transform = `translate(${-hot.x * by}px, ${-hot.y * by}px) scale(${by})`;
      draw();
    },
    open() { keyboard.disabled = false; keys.enable(true); fit(); },
    close() {
      pad.cancel(); if (typing()) field.blur();
      keyboard.disabled = true; keys.enable(false);
      size = { width: 0, height: 0 }; canvas.style.transform = '';
    },
  };
}
