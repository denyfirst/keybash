import test from 'node:test';
import assert from 'node:assert/strict';
import { keepTyped, whenAway } from './away.mjs';

// A page whose clock and timers the test moves: advance runs the timers that
// come due, unless the browser holds them back.
function fixture() {
  let time = 1000, listener, next = 1, forgot = 0;
  const timers = new Map(), page = { visibilityState: 'visible', addEventListener: (name, f) => { assert.equal(name, 'visibilitychange'); listener = f; } };
  whenAway(page, () => { forgot += 1; }, { now: () => time, wait: (f, ms) => { timers.set(next, [time + ms, f]); return next++; }, stop: id => { timers.delete(id); } });
  return {
    show: state => { page.visibilityState = state; listener(); },
    advance: (ms, { asleep = false } = {}) => { time += ms; if (!asleep) for (const [id, [at, f]] of [...timers]) if (at <= time) { timers.delete(id); f(); } },
    forgot: () => forgot, waiting: () => timers.size,
  };
}

test('what is typed stays while somebody looks something up', () => {
  const p = fixture();
  for (const away of [0, 1000, 60_000, keepTyped - 1]) { p.show('hidden'); p.advance(away); p.show('visible'); }
  assert.equal(p.forgot(), 0); assert.equal(p.waiting(), 0);
  p.advance(24 * 60 * 60 * 1000); assert.equal(p.forgot(), 0, 'a page in view forgot');
});

test('it goes once the page was out of view for five minutes, back or not', () => {
  assert.equal(keepTyped, 5 * 60 * 1000);
  const p = fixture(); p.show('hidden'); p.advance(keepTyped - 1); assert.equal(p.forgot(), 0); p.advance(1); assert.equal(p.forgot(), 1);
  p.show('visible'); p.show('hidden'); p.advance(keepTyped); assert.equal(p.forgot() >= 2, true, 'it forgot only the first time');
});

test('it goes when the page comes back late, though no timer ran', () => {
  const p = fixture(); p.show('hidden'); p.advance(keepTyped, { asleep: true }); assert.equal(p.forgot(), 0); p.show('visible'); assert.equal(p.forgot(), 1);
  const back = fixture(); back.show('hidden'); back.advance(-1, { asleep: true }); back.show('visible'); assert.equal(back.forgot(), 1, 'a clock that went back');
});

test('a second word that the page is hidden does not begin the time again', () => {
  const p = fixture(); p.show('hidden'); p.advance(keepTyped - 1); p.show('hidden'); assert.equal(p.waiting(), 1); p.advance(1); assert.equal(p.forgot(), 1);
  const q = fixture(); q.show('visible'); assert.equal(q.forgot(), 0, 'a page that was never away forgot');
});
