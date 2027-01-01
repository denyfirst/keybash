// The terminal under a finger. A phone's own keyboard has no Esc, Tab, Ctrl or
// arrows, so a row of them stands on top of it, only where the main pointer is
// a finger (style.css). The keyboard covers the page rather than making it
// smaller, so the session keeps to what is still in sight. And a finger that
// moves over the terminal scrolls it, as a wheel does.
//
// The row's keys go in the way a keyboard's do, through xterm's own input. So
// what Keybash records, limits and refuses is the same for them.

const arrows = { up: 'A', down: 'B', right: 'C', left: 'D' };

// One key of the row, in the bytes a keyboard's own would send: an arrow in the
// form the program asked for, and with Ctrl the one that steps a word.
export function keyBytes(name, { ctrl = false, application = false } = {}) {
  if (name === 'esc') return '\x1b';
  if (name === 'tab') return '\t';
  if (!Object.hasOwn(arrows, name)) throw new Error('no such key');
  return `\x1b${ctrl ? '[1;5' : application ? 'O' : '['}${arrows[name]}`;
}

// What Ctrl makes of one typed character, or null where it makes nothing.
export function controlOf(text) {
  if (text === ' ') return '\0';
  if (text === '?') return '\x7f';
  if (text === '/') return '\x1f';
  return /^[@-_a-z]$/.test(text) ? String.fromCharCode(text.charCodeAt(0) & 0x1f) : null;
}

// Whole lines of a finger's way over the terminal; the rest waits for more.
export function wholeLines(way, height) {
  const lines = height > 0 ? Math.trunc(way / height) : 0;
  return { lines, rest: height > 0 ? way - lines * height : 0 };
}

// The buttons of a row of keys. press(name, held) is one press; held is what
// state() said as the finger came down, so that an arrow repeats with the Ctrl
// it began with. Held down, an arrow repeats as a keyboard's does. Another key
// may mean something else when it is held: rests(name) does that, and says true.
const repeatAfter = 450, repeatEvery = 70;
export function keyRow(row, { press, repeats, rests = () => false, state = () => false }) {
  const buttons = [...row.querySelectorAll('button')];
  let timer = 0, repeated = false;
  const stop = () => { clearTimeout(timer); timer = 0; };
  const again = (name, held) => { repeated = true; press(name, held); timer = setTimeout(again, repeatEvery, name, held); };
  for (const button of buttons) {
    const name = button.dataset.key;
    // What had the keys keeps them, and so the phone's keyboard stays as it is.
    button.addEventListener('mousedown', event => event.preventDefault());
    button.addEventListener('pointerdown', event => {
      stop(); repeated = false;
      if (!event.isPrimary || event.button !== 0) return;
      timer = repeats(name) ? setTimeout(again, repeatAfter, name, state()) : setTimeout(() => { repeated = rests(name); }, repeatAfter);
    });
    for (const over of ['pointerup', 'pointercancel', 'pointerleave']) button.addEventListener(over, stop);
    button.addEventListener('click', event => {
      stop();
      // The finger that repeated a key, or held it, has had what it asked for.
      if (event.detail === 0 || !repeated) press(name, state());
    });
  }
  row.addEventListener('contextmenu', event => event.preventDefault());
  addEventListener('blur', stop);
  return { enable(on) { for (const button of buttons) button.disabled = !on; if (!on) stop(); } };
}

// paste is what the Paste button does: Ctrl then V asks for it, and never
// reaches the server as ^V, which would have the shell take the next paste's
// mark for a character and run its lines.
export function phoneKeys({ term, paste }) {
  const row = document.querySelector('.keys'), ctrlKey = row.querySelector('[data-key=ctrl]');
  const area = term.textarea;
  let ctrl = false, word = -1;
  const hold = on => { ctrl = on; ctrlKey.setAttribute('aria-pressed', String(on)); };
  // A phone's keyboard may keep a word to itself until it is finished, and
  // xterm waits for that. It is asked not to suggest words, so that it has no
  // reason to. Where it keeps one all the same, a key of the row, or Ctrl, takes
  // what there is of it: leaving the field ends the word, and xterm drops it.
  area.setAttribute('autocomplete', 'off');
  area.addEventListener('compositionstart', () => { word = area.value.length; });
  area.addEventListener('compositionend', () => { word = -1; });
  const takeWord = () => {
    if (word < 0) return '';
    const text = area.value.slice(word);
    area.blur(); area.focus({ preventScroll: true });
    word = -1;
    return text;
  };
  const finishWord = () => { const text = takeWord(); if (text) term.input(text); };
  area.addEventListener('input', () => { if (ctrl && word >= 0 && area.value.length > word) finishWord(); });

  // The keyboard stays as it is: up, or down for reading. Only Ctrl calls it up,
  // as a letter has to follow.
  const press = (name, withCtrl) => {
    if (name === 'ctrl') { const on = !ctrl; hold(false); finishWord(); hold(on); term.focus(); return; }
    hold(false); finishWord();
    term.input(keyBytes(name, { ctrl: withCtrl, application: term.modes.applicationCursorKeysMode }));
  };
  const keys = keyRow(row, { press, repeats: name => Object.hasOwn(arrows, name), state: () => ctrl });

  return {
    // What the terminal is about to send, once Ctrl has had its say. A
    // program's question is answered by xterm itself, always from ESC on:
    // that goes as it is, and Ctrl still waits for its letter.
    typed(data) {
      if (!ctrl || data.startsWith('\x1b')) return data;
      hold(false);
      const control = controlOf(data);
      if (control === '\x16') { paste(); return ''; }
      return control ?? data;
    },
    release() { hold(false); },
    enable(on) { keys.enable(on); if (!on) hold(false); },
  };
}

// A finger moves the terminal's lines with it, as far as it moves: back through
// what was printed, or, in a program that has the whole screen or asked for the
// mouse, as a wheel would. The browser would take the same finger for its own,
// and a pull down for a reload, which ends the session; style.css says no.
export function swipeScrolls(term, holder) {
  let finger = null, at = 0, way = 0;
  holder.addEventListener('pointerdown', event => {
    if (event.pointerType !== 'touch') return;
    // A second finger is a pinch: nothing scrolls until both are gone.
    finger = event.isPrimary ? event.pointerId : null; at = event.clientY; way = 0;
  });
  holder.addEventListener('pointermove', event => {
    if (event.pointerId !== finger) return;
    const screen = term.element?.querySelector('.xterm-screen');
    if (!screen) return;
    const { lines, rest } = wholeLines(way + at - event.clientY, screen.getBoundingClientRect().height / term.rows);
    at = event.clientY; way = rest;
    if (!lines) return;
    if (term.buffer.active.type === 'normal' && term.modes.mouseTrackingMode === 'none') { term.scrollLines(lines); return; }
    for (let i = 0; i < Math.abs(lines); i++) screen.dispatchEvent(new WheelEvent('wheel', { deltaY: Math.sign(lines), deltaMode: WheelEvent.DOM_DELTA_LINE, clientX: event.clientX, clientY: event.clientY, bubbles: true, cancelable: true }));
  });
  for (const over of ['pointerup', 'pointercancel']) holder.addEventListener(over, event => { if (event.pointerId === finger) finger = null; });
}

// The least a keyboard takes, and the least height the bar is worth.
const keyboardLeast = 80, barLeast = 240;

// The session's height and place while a keyboard covers the page: what is
// left in sight, wherever the browser moved it. The page asks for that itself
// (interactive-widget); Safari does not take it, and there this does it. Null
// when nothing is covered, or a pinch made the page larger: then the style
// sheet's own height stands. low says that a phone on its side has no room for
// the bar as well, until its keyboard goes.
export function inSight({ page, height, top, scale }) {
  const covered = Math.abs(scale - 1) < 0.01 && page - height > keyboardLeast;
  return { box: covered ? { height, top: Math.max(0, top) } : null, low: (covered ? height : page) < barLeast };
}
export function keepInSight(session) {
  const seen = globalThis.visualViewport;
  if (!seen) return;
  const finger = matchMedia('(pointer: coarse)');
  const fit = () => {
    const { box, low } = inSight({ page: document.documentElement.clientHeight, height: seen.height, top: seen.offsetTop, scale: seen.scale });
    // In full screen the browser's own rules keep the session as large as the
    // screen, so what the keyboard covers is left empty inside it.
    session.style.paddingBottom = box && document.fullscreenElement === session ? `${Math.max(0, document.documentElement.clientHeight - box.height - box.top)}px` : '';
    session.style.height = box ? `${box.height}px` : '';
    session.style.translate = box ? `0 ${box.top}px` : '';
    session.classList.toggle('low', low && finger.matches);
  };
  for (const change of ['resize', 'scroll']) seen.addEventListener(change, fit);
  fit();
}
