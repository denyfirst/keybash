import test from 'node:test';
import assert from 'node:assert/strict';
import { watchConnection, cutOff, quietAfter, lostAfter } from './connection.mjs';

const alive = '{"type":"alive"}';
// A clock the test moves by hand. Timers run at their moment, or all late when
// the page stood still.
function page() {
  let time = 1000, next = null;
  const said = [];
  const watch = watchConnection({
    quiet: () => said.push('quiet'), back: () => said.push('back'), lost: () => said.push('lost'),
    now: () => time, later: (run, wait) => { next = { run, at: time + wait }; return next; }, drop: timer => { if (next === timer) next = null; }
  });
  return {
    watch, said, running: () => next !== null,
    pass(ms) { const end = time + ms; while (next && next.at <= end) { time = next.at; const { run } = next; next = null; run(); } time = end; },
    // Nothing on the page runs for ms; then its timer comes, late.
    sleep(ms) { time += ms; if (next) { const { run } = next; next = null; run(); } }
  };
}

test('silence is told once, and then the connection is lost once', () => {
  const p = page();
  p.pass(quietAfter - 1); assert.deepEqual(p.said, []);
  p.pass(1); assert.deepEqual(p.said, ['quiet']);
  p.pass(lostAfter - quietAfter - 1); assert.deepEqual(p.said, ['quiet']);
  p.pass(1); assert.deepEqual(p.said, ['quiet', 'lost']);
  assert.equal(p.running(), false, 'it still looks after the end');
  p.watch.heard(alive); p.pass(5 * lostAfter);
  assert.deepEqual(p.said, ['quiet', 'lost'], 'something was said after the end');
});

test('the gateway\'s word alone keeps a quiet session', () => {
  const p = page();
  for (let i = 0; i < 100; i++) { p.pass(5000); assert.equal(p.watch.heard(alive), true); }
  assert.deepEqual(p.said, []);
});

test('anything that comes counts, and only the gateway\'s word is kept from the page', () => {
  const p = page();
  for (const data of [new ArrayBuffer(8), '{"type":"ended","reason":"idle"}', ' {"type":"alive"}', '{"type":"alive","x":1}', '']) {
    p.pass(quietAfter - 1000); assert.equal(p.watch.heard(data), false, `kept ${data}`);
  }
  assert.deepEqual(p.said, []);
});

test('a connection that comes back is told, and counts from there', () => {
  const p = page();
  p.pass(lostAfter - 1000); p.watch.heard(alive);
  assert.deepEqual(p.said, ['quiet', 'back']);
  p.watch.heard(alive); assert.deepEqual(p.said, ['quiet', 'back'], 'told twice');
  p.pass(quietAfter - 1); assert.deepEqual(p.said, ['quiet', 'back']);
  p.pass(lostAfter); assert.deepEqual(p.said, ['quiet', 'back', 'quiet', 'lost']);
});

test('a page that stood still judges only after what came meanwhile', () => {
  // A tab put to sleep: the browser answered for it, and the gateway's words
  // are handed over right after it wakes.
  const tab = page();
  tab.sleep(10 * lostAfter); assert.deepEqual(tab.said, [], 'judged before anything was handed over');
  tab.watch.heard(alive); tab.pass(5000); assert.deepEqual(tab.said, []);
  // A computer that slept: nothing was handed over, so it is lost.
  const computer = page();
  computer.sleep(10 * lostAfter); computer.pass(1000);
  assert.deepEqual(computer.said, ['lost']);
  // A hidden tab's timer runs once a minute; its messages still count.
  const hidden = page();
  for (let i = 0; i < 20; i++) { for (let j = 0; j < 11; j++) hidden.watch.heard(alive); hidden.sleep(60000); }
  assert.deepEqual(hidden.said, []);
});

test('after stop nothing is said', () => {
  const p = page();
  p.pass(quietAfter); p.watch.stop(); p.watch.heard(alive); p.pass(2 * lostAfter);
  assert.deepEqual(p.said, ['quiet']); assert.equal(p.running(), false);
});

test('only a close without a word is cut off', () => {
  assert.equal(cutOff({ code: 1006 }), true);
  for (const code of [1000, 1001, 1005, 1008, 4001, 4018, undefined]) assert.equal(cutOff({ code }), false, `${code}`);
});
