import test from 'node:test';
import assert from 'node:assert/strict';
import { roomFor, placeView, followPointer, pinchView, pointerWithin, pointerGain, wheelFor, touchpad, typedChange, pastedText, keyOf, filler } from './remote-desktop-touch.mjs';
import { scanCode } from './remote-desktop-input.mjs';

const near = (a, b, words) => assert.ok(Math.abs(a - b) < 1e-9, `${words ?? ''} ${a}, not ${b}`);

test('a phone gets a desktop Windows has room in, in its own shape, and a tablet its own space', () => {
  const [w, h] = roomFor(360, 600);
  near(w, 640); near(h, 600 * 640 / 360);
  assert.deepEqual(roomFor(780, 360).map(Math.round), [1387, 640]);
  // At most twice the screen, where text can still be read.
  assert.deepEqual(roomFor(300, 600), [600, 1200]); assert.deepEqual(roomFor(700, 200), [1400, 400]);
  assert.deepEqual(roomFor(768, 1024), [768, 1024]); assert.deepEqual(roomFor(0, 0), [0, 0]);
});

test('the picture leaves no gap it could fill, and stands in the middle where it is smaller', () => {
  const desktop = { width: 1000, height: 500 }, room = { width: 400, height: 300 };
  assert.deepEqual(placeView({ k: 0.4, x: 50, y: -70 }, desktop, room), { k: 0.4, x: 0, y: 50 });
  assert.deepEqual(placeView({ k: 1, x: 50, y: -700 }, desktop, room), { k: 1, x: 0, y: -200 });
  assert.deepEqual(placeView({ k: 1, x: -250, y: -90 }, desktop, room), { k: 1, x: -250, y: -90 });
  // It follows the pointer as far as it must, and not before.
  const view = { k: 1, x: -100, y: 0 };
  assert.deepEqual(followPointer(view, { x: 300, y: 100 }, desktop, room), view);
  assert.deepEqual(followPointer(view, { x: 480, y: 100 }, desktop, room), { k: 1, x: -128, y: 0 });
  assert.deepEqual(followPointer(view, { x: 999, y: 499 }, desktop, room), { k: 1, x: -600, y: -200 });
  assert.deepEqual(followPointer({ k: 1, x: -600, y: -200 }, { x: 0, y: 0 }, desktop, room), { k: 1, x: 0, y: 0 });
});

test('a pinch keeps what is between the fingers, within its two sizes', () => {
  const desktop = { width: 1000, height: 1000 }, room = { width: 400, height: 400 }, view = { k: 1, x: -300, y: -300 };
  const larger = pinchView(view, 1.5, { x: 200, y: 100 }, { x: 0, y: 0 }, desktop, room, 0.4, 3);
  near((200 - larger.x) / larger.k, 500); near((100 - larger.y) / larger.k, 400); near(larger.k, 1.5);
  const moved = pinchView(view, 1, { x: 200, y: 100 }, { x: 10, y: -20 }, desktop, room, 0.4, 3);
  assert.deepEqual(moved, { k: 1, x: -290, y: -320 });
  near(pinchView(view, 100, { x: 0, y: 0 }, { x: 0, y: 0 }, desktop, room, 0.4, 3).k, 3);
  assert.deepEqual(pinchView(view, 0.001, { x: 0, y: 0 }, { x: 0, y: 0 }, desktop, room, 0.4, 3), { k: 0.4, x: 0, y: 0 });
});

test('the pointer comes along into what is in sight, and the picture stays', () => {
  const desktop = { width: 1000, height: 1000 }, room = { width: 400, height: 400 };
  for (const view of [{ k: 1, x: -300, y: -300 }, { k: 1, x: 0, y: -600 }, { k: 2, x: -1600, y: 0 }, { k: 0.4, x: 0, y: 0 }]) for (const from of [{ x: 0, y: 0 }, { x: 999, y: 999 }, { x: 500, y: 20 }]) {
    const at = pointerWithin(from, view, desktop, room);
    assert.ok(at.x >= 0 && at.y >= 0 && at.x <= 999 && at.y <= 999);
    const kept = followPointer(view, at, desktop, room); near(kept.x, view.x); near(kept.y, view.y);
  }
  assert.deepEqual(pointerWithin({ x: 500, y: 420 }, { k: 1, x: -300, y: -300 }, desktop, room), { x: 500, y: 420 });
});

test('a slow finger is exact and a quick one goes further, up to a limit', () => {
  assert.equal(pointerGain(2, 16), 1); assert.equal(pointerGain(0, 0), 1); assert.equal(pointerGain(10, 0), 1);
  assert.ok(pointerGain(16, 16) > 1.5); near(pointerGain(1000, 16), 2.6);
});

test('the wheel turns as far as the fingers go', () => {
  near(wheelFor(54, 1), 120); near(wheelFor(-27, 0.5), -120); assert.equal(wheelFor(50, 0), 0);
});

// The touchpad, with a clock of its own. Each act is a word.
function pad() {
  const said = []; let t = 0, timers = [], ids = 0;
  const point = touchpad({
    move: (dx, dy) => said.push(`move ${dx},${dy}`), click: button => said.push(button), press: () => said.push('press'), release: () => said.push('release'),
    scroll: (dx, dy) => said.push(`scroll ${dx},${dy}`), pinch: by => said.push(`pinch ${by.toFixed(2)}`), settle: () => said.push('settle'),
  }, { now: () => t, wait: (run, ms) => { timers.push({ id: ++ids, at: t + ms, run }); return ids; }, stop: id => { timers = timers.filter(one => one.id !== id); } });
  const pass = ms => { for (const end = t + ms; ;) { const next = timers.filter(one => one.at <= end).sort((a, b) => a.at - b.at)[0]; if (!next) { t = end; return; } timers = timers.filter(one => one !== next); t = next.at; next.run(); } };
  return { ...point, pass, take: () => said.splice(0), waiting: () => timers.length };
}

test('one finger: a move, a tap, two taps', () => {
  const p = pad();
  p.down(1, 0, 0); p.move(1, 6, 0); assert.deepEqual(p.take(), [], 'a tap may slip a little');
  p.move(1, 9, 0); p.move(1, 14, 3); p.up(1); assert.deepEqual(p.take(), ['move 5,3']);
  p.pass(1000); p.down(1, 0, 0); p.pass(300); p.up(1); assert.deepEqual(p.take(), ['left']);
  p.pass(100); p.down(1, 5, 5); p.pass(50); p.up(1); assert.deepEqual(p.take(), ['left']);
  p.pass(1000); p.down(1, 0, 0); p.pass(301); p.up(1); assert.deepEqual(p.take(), [], 'a rest is no tap');
  assert.equal(p.waiting(), 0);
});

test('tapped, then held: it takes hold once Windows would not call it a double click', () => {
  const p = pad();
  p.down(1, 0, 0); p.up(1); p.pass(100); p.down(1, 0, 0); p.pass(219); assert.deepEqual(p.take(), ['left']);
  // Held long enough, yet too soon after the first press: what it moves waits.
  p.pass(81); p.move(1, 20, 0); assert.deepEqual(p.take(), []);
  p.pass(119); assert.deepEqual(p.take(), []); p.pass(1); assert.deepEqual(p.take(), ['press', 'move 20,0']);
  p.move(1, 25, 1); p.down(2, 90, 90); p.move(2, 99, 99); p.move(1, 30, 1); p.up(2); p.up(1); assert.deepEqual(p.take(), ['move 5,1', 'move 5,0', 'release']);
  // Let go before it took hold, it is the second tap of two.
  p.pass(1000); p.down(1, 0, 0); p.up(1); p.pass(50); p.down(1, 0, 0); p.pass(250); p.up(1); assert.deepEqual(p.take(), ['left', 'left']); p.pass(1000); assert.deepEqual(p.take(), []);
  // One that moves at once only moves the pointer.
  p.down(1, 0, 0); p.up(1); p.pass(50); p.down(1, 0, 0); p.move(1, 10, 0); p.pass(800); p.move(1, 15, 0); p.up(1); assert.deepEqual(p.take(), ['left', 'move 5,0']);
  // The browser takes the finger away, or the session ends: nothing stays pressed.
  p.pass(1000); p.down(1, 0, 0); p.up(1); p.pass(50); p.down(1, 0, 0); p.pass(800); p.cancel(); assert.deepEqual(p.take(), ['left', 'press', 'release']);
  p.down(1, 0, 0); p.up(1); p.pass(50); p.down(1, 0, 0); p.pass(100); p.cancel(); p.pass(1000); assert.deepEqual(p.take(), ['left']);
});

test('two fingers: a right click, a scroll or a pinch, never two of them', () => {
  const p = pad(), two = (...points) => points.forEach(([x, y], i) => p.move(i + 1, x, y));
  p.down(1, 0, 0); p.down(2, 50, 0); p.pass(200); p.up(1); assert.deepEqual(p.take(), []); p.up(2); assert.deepEqual(p.take(), ['right']);
  p.down(1, 0, 0); p.down(2, 50, 0); p.pass(500); p.up(1); p.up(2); assert.deepEqual(p.take(), [], 'a rest is no right click');
  p.down(1, 0, 0); p.down(2, 50, 0); two([0, 12], [50, 12]); two([0, 20], [50, 20]); two([-40, 30], [90, 30]); p.up(1); p.move(2, 90, 90); p.up(2);
  const scrolled = p.take(); assert.ok(scrolled.length > 1 && scrolled.every(act => act.startsWith('scroll ') || act === 'settle'), scrolled.join());
  p.down(1, 100, 0); p.down(2, 150, 0); two([85, 0], [165, 0]); two([70, 0], [180, 0]); p.up(1); p.move(2, 300, 0); p.up(2);
  const pinched = p.take(); assert.ok(pinched.filter(act => act.startsWith('pinch ')).length >= 1 && pinched.every(act => act.startsWith('pinch ') || act === 'settle'), pinched.join());
  // A second finger that comes while the first is on its way makes no right click.
  p.down(1, 0, 0); p.move(1, 20, 0); p.move(1, 30, 0); p.down(2, 60, 0); p.up(1); p.up(2); assert.deepEqual(p.take().filter(act => act === 'right' || act === 'left'), []);
  // Three do nothing, and the one that stays last does nothing either.
  p.down(1, 0, 0); p.down(2, 50, 0); p.down(3, 99, 0); p.up(3); p.up(2); p.up(1); assert.deepEqual(p.take().filter(act => act !== 'settle'), [], 'a tap of three');
  p.down(1, 0, 0); p.down(2, 50, 0); p.down(3, 99, 0); p.up(1); p.move(2, 80, 40); p.up(2); p.up(3); assert.deepEqual(p.take().filter(act => act !== 'settle'), []);
  // And a finger after all that is an ordinary one.
  p.pass(1000); p.down(4, 0, 0); p.up(4); assert.deepEqual(p.take(), ['left']);
  p.up(9); p.move(9, 1, 1); assert.deepEqual(p.take(), [], 'a finger nobody put down');
});

test('what a phone typed: the change alone', () => {
  const typed = (before, after) => typedChange(filler + before, filler + after);
  assert.deepEqual(typed('', 'a'), { back: 0, text: 'a' });
  assert.deepEqual(typed('teh', 'the '), { back: 2, text: 'he ' });
  assert.deepEqual(typed('abc', 'ab'), { back: 1, text: '' });
  assert.deepEqual(typed('abc', 'abc'), { back: 0, text: '' });
  // A letter of two halves is one letter.
  assert.deepEqual(typed('a😀', 'a'), { back: 1, text: '' }); assert.deepEqual(typed('😀', '😁'), { back: 1, text: '😁' });
  // Nothing of the filler was typed, so it is one letter at most.
  assert.deepEqual(typedChange(filler, filler.slice(1)), { back: 1, text: '' });
  assert.deepEqual(typedChange(filler, ''), { back: 1, text: '' });
  assert.deepEqual(typedChange(filler + 'abc', ''), { back: 4, text: '' });
  assert.deepEqual(typedChange(filler, filler.slice(0, 20) + 'x' + filler.slice(20)), { back: 0, text: 'x' });
  assert.deepEqual(typedChange(filler + 'abc', 'x'), { back: 4, text: 'x' });
});

test('what a keyboard gives at once is a paste when nobody typed it', () => {
  for (const text of ['a', 'word ', 'a whole spoken sentence, with a comma', '\n', '\t', 'ə', '😀', '👨‍👩‍👧', 'می‌خواهم', '❤️', '\u202e']) assert.equal(pastedText(text), false, JSON.stringify(text));
  for (const text of ['a\n', '\n\n', 'dir\r\ndel', 'a\u202eb', 'a\u200bb', 'a\x1b[', 'x'.repeat(501)]) assert.equal(pastedText(text), true, JSON.stringify(text));
});

test('a letter with Ctrl or Alt goes by its key', () => {
  for (const c of 'abcdefghijklmnopqrstuvwxyzABCXYZ0123456789 \n-=[];\'`\\,./') assert.notEqual(scanCode(keyOf(c)), null, JSON.stringify(c));
  assert.equal(keyOf('c'), 'KeyC'); assert.equal(keyOf('C'), 'KeyC'); assert.equal(keyOf('7'), 'Digit7');
  for (const c of ['ə', 'ж', '!', '😀', '', undefined, 'toString', '__proto__']) assert.equal(keyOf(c), null, String(c));
});
