import test from 'node:test';
import assert from 'node:assert/strict';

// The canvases the renderer draws on, as plain recorders. The surfaces and
// tiles are counted until the renderer gives them back.
class Context {
  constructor(log) { this.log = log; this.fillStyle = ''; }
  drawImage(...a) { this.log.push(['drawImage', a.length]); }
  putImageData(image, x, y) { this.log.push(['putImageData', image.width, image.height, x, y]); }
  fillRect(...a) { this.log.push(['fillRect', ...a]); }
  clearRect() {} save() {} restore() {} beginPath() {} rect() {} clip() {}
}
const log = [];
globalThis.HTMLCanvasElement = class { constructor() { this.width = 0; this.height = 0; this.ctx = new Context(log); } getContext() { return this.ctx; } };
const canvases = new Set(), pixels = () => [...canvases].reduce((sum, c) => sum + c.width * c.height, 0);
globalThis.OffscreenCanvas = class { constructor(w, h) { this.width = w; this.height = h; this.ctx = new Context(log); canvases.add(this); } getContext() { return this.ctx; } };
globalThis.ImageData = class { constructor(data, width, height) { Object.assign(this, { data, width, height }); } };
// A decoder that gives a picture for each it is sent, or holds them all back
// until it is told to give one.
let holding = false;
const owed = [], decoders = [], pictures = new Set(), alive = () => decoders.filter(d => d.state !== 'closed').length;
globalThis.EncodedVideoChunk = class { constructor(init) { Object.assign(this, init); } };
globalThis.VideoDecoder = class {
  constructor({ output, error }) { Object.assign(this, { output, error, state: 'unconfigured' }); decoders.push(this); }
  configure() { this.state = 'configured'; }
  decode() {
    const give = () => {
      const picture = { displayWidth: 64, displayHeight: 64, close: () => pictures.delete(picture) };
      pictures.add(picture); queueMicrotask(() => this.output(picture));
    };
    if (holding) owed.push(give); else give();
  }
  flush() { return holding ? new Promise(() => {}) : Promise.resolve(); }
  close() { if (this.state === 'closed') throw new Error('closed already'); this.state = 'closed'; }
};
const { createRenderer, limits, nalUnits, avcCodec } = await import('./remote-desktop-gfx.mjs');
const settle = (ms = 0) => new Promise(resolve => setTimeout(resolve, ms));

// Records as Keybash's patch writes them (gfx.rs), little endian.
class Records {
  constructor() { this.b = []; }
  u8(v) { this.b.push(v & 0xff); return this; }
  u16(v) { return this.u8(v).u8(v >> 8); }
  u32(v) { return this.u16(v & 0xffff).u16(v >>> 16); }
  rect(l, t, r, b) { return this.u16(l).u16(t).u16(r).u16(b); }
  bytes(data) { this.u32(data.length); for (const x of data) this.u8(x); return this; }
  reset(w, h) { return this.u8(1).u32(w).u32(h); }
  create(id, w, h) { return this.u8(2).u16(id).u16(w).u16(h).u8(0); }
  remove(id) { return this.u8(3).u16(id); }
  scaled(id, w, h) { return this.u8(14).u16(id).u32(0).u32(0).u32(w).u32(h); }
  map(id) { return this.u8(4).u16(id).u32(0).u32(0); }
  fill(id, rects) { this.u8(5).u16(id).u8(1).u8(2).u8(3).u8(255).u16(rects.length); for (const r of rects) this.rect(...r); return this; }
  copy(from, to, rect, points) { this.u8(6).u16(from).u16(to).rect(...rect).u16(points.length); for (const p of points) this.u16(p[0]).u16(p[1]); return this; }
  avc420(id, rect, data) { return this.u8(11).u16(id).rect(...rect).u16(0).bytes(data); }
  close() { return this.u8(16); }
  fromCache(slot, id, points) { this.u8(8).u16(slot).u16(id).u16(points.length); for (const p of points) this.u16(p[0]).u16(p[1]); return this; }
  toCache(id, slot, rect) { return this.u8(7).u16(id).u16(slot).rect(...rect); }
  evict(slot) { return this.u8(9).u16(slot); }
  bitmap(id, rect, data) { return this.u8(10).u16(id).rect(...rect).bytes(data); }
  end(id) { return this.u8(13).u32(id); }
  get array() { return Uint8Array.from(this.b); }
}
const key = [0, 0, 1, 0x67, 0x64, 0, 0x28, 0, 0, 1, 0x65, 0x88];
const fresh = () => ({ renderer: createRenderer(), canvas: new HTMLCanvasElement() });

test('a frame is drawn on the page\'s canvas', async () => {
  const { renderer, canvas } = fresh();
  log.length = 0;
  const pixels = new Array(2 * 2 * 4).fill(7);
  assert.equal(renderer.apply(canvas, new Records().reset(64, 32).create(1, 64, 32).map(1).fill(1, [[0, 0, 8, 8]]).bitmap(1, [4, 4, 6, 6], pixels).end(1).array), undefined);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(canvas.width, 64);
  assert.equal(canvas.height, 32);
  assert.ok(log.some(([name, w, h]) => name === 'putImageData' && w === 2 && h === 2));
  assert.ok(log.some(([name]) => name === 'drawImage'), 'the surface reached the canvas');
  assert.equal(renderer.stats.frames, 1);
});

// The bounds stand here a second time, so that none gets wider unseen.
test('the bounds are the written ones', () => {
  assert.deepEqual({ ...limits }, {
    width: 3840, height: 2160, surfaces: 16, surfacePixels: 16588800, cacheSlots: 4096, cachePixels: 4194304,
    items: 4096, decoders: 4, bytes: 67108864, commands: 131072, units: 64, framesAhead: 3, waitMs: 250,
    pictures: 32, held: 268435456, commandBytes: 64, picturesFar: 20, heldFar: 134217728, stuckMs: 20000,
    rects: 48, turnMs: 50
  });
  assert.ok(Object.isFrozen(limits));
});

test('records outside the bounds end the desktop', () => {
  const cases = {
    'a desktop past full HD at 200%': new Records().reset(limits.width + 1, 100),
    'an empty desktop': new Records().reset(0, 100),
    'a surface past the bounds': new Records().reset(64, 64).create(1, 100, limits.height + 1),
    'a record cut short': new Records().reset(64, 64).u8(2).u16(1),
    'a length past the batch': new Records().reset(64, 64).create(1, 8, 8).u8(10).u16(1).rect(0, 0, 1, 1).u32(4),
    'an unknown record': new Records().u8(99),
    'a bitmap of the wrong size': new Records().reset(64, 64).create(1, 8, 8).bitmap(1, [0, 0, 2, 2], [1, 2, 3]),
    'too many rectangles': (() => { const r = new Records().reset(64, 64).create(1, 8, 8).u8(5).u16(1).u32(0).u16(limits.items + 1); for (let i = 0; i <= limits.items; i++) r.rect(0, 0, 1, 1); return r; })()
  };
  for (const [name, records] of Object.entries(cases)) {
    const { renderer, canvas } = fresh();
    assert.throws(() => renderer.apply(canvas, records.array), Error, name);
  }
});

test('surfaces and the cache stay within their memory', () => {
  let { renderer, canvas } = fresh();
  const many = new Records().reset(64, 64);
  for (let id = 0; id < limits.surfaces; id++) many.create(id, 8, 8);
  renderer.apply(canvas, many.array);
  assert.throws(() => renderer.apply(canvas, new Records().create(limits.surfaces, 8, 8).array), /too many surfaces/);
  ({ renderer, canvas } = fresh());
  renderer.apply(canvas, new Records().reset(64, 64).create(1, limits.width, limits.height).create(2, limits.width, limits.height).array);
  assert.throws(() => renderer.apply(canvas, new Records().create(3, 8, 8).array), /too many surfaces/);
  // Replacing or deleting a surface gives its memory back, and a reset all of it.
  ({ renderer, canvas } = fresh());
  for (let i = 0; i < 50; i++) renderer.apply(canvas, new Records().reset(64, 64).create(1, limits.width, limits.height).create(1, limits.width, limits.height).create(2, limits.width, limits.height).remove(2).array);
  ({ renderer, canvas } = fresh());
  renderer.apply(canvas, new Records().reset(64, 64).create(1, 2048, 2048).toCache(1, 0, [0, 0, 2048, 2048]).array);
  assert.throws(() => renderer.apply(canvas, new Records().toCache(1, 1, [0, 0, 1, 1]).array), /cache overflow/);
  renderer.apply(canvas, new Records().evict(0).toCache(1, 1, [0, 0, 2048, 2048]).array);
  renderer.apply(canvas, new Records().evict(1).toCache(1, limits.cacheSlots - 1, [0, 0, 1, 1]).array);
  assert.throws(() => renderer.apply(canvas, new Records().toCache(1, limits.cacheSlots, [0, 0, 1, 1]).array), /cache overflow/);
});

test('a tile leaves the cache\'s memory as it leaves its count', async () => {
  const whole = [0, 0, 2048, 2048], area = 2048 * 2048;
  // Each way Windows can take a slot off the count, ten times over, each time
  // another slot. A slot taken again is the same one.
  const again = 'a slot taken again', ways = {
    'the channel closed and opened again': r => r.close(),
    'an empty rectangle put over it': (r, slot) => r.toCache(1, slot, [0, 0, 0, 0]),
    'a rectangle off the surface put over it': (r, slot) => r.toCache(1, slot, [3000, 3000, 3001, 3001]),
    'a rectangle of a surface that is not there': (r, slot) => r.toCache(9, slot, whole),
    [again]: r => r,
    'a slot given back': (r, slot) => r.evict(slot)
  };
  for (const [name, way] of Object.entries(ways)) {
    canvases.clear();
    const { renderer, canvas } = fresh(), start = slot => way(new Records().reset(64, 64).create(1, 2048, 2048).toCache(1, slot, whole), slot);
    for (let i = 0; i < 10; i++) {
      renderer.apply(canvas, start(name === again ? 0 : i).end(i).array);
      await settle();
      assert.ok(pixels() <= 2 * area, `${name}: ${pixels()} pixels held`);
    }
    // What is off the count is not drawn either.
    renderer.apply(canvas, start(0).array);
    log.length = 0;
    renderer.apply(canvas, new Records().create(1, 64, 64).fromCache(0, 1, [[0, 0]]).array);
    assert.equal(log.filter(([did]) => did === 'drawImage').length, name === again ? 1 : 0, name);
    renderer.close();
    assert.equal(pixels(), 0, `${name}: held after the end`);
  }
  // A rectangle that is partly off the surface takes what it is counted for.
  canvases.clear();
  const { renderer, canvas } = fresh();
  renderer.apply(canvas, new Records().reset(64, 64).create(1, 8, 8).toCache(1, 0, [4, 4, 60000, 60000]).array);
  assert.equal(pixels(), 8 * 8 + 4 * 4);
  renderer.close();
});

test('surfaces and copies within one give their memory back', async () => {
  canvases.clear();
  const { renderer, canvas } = fresh();
  for (let i = 0; i < 20; i++) {
    renderer.apply(canvas, new Records().reset(64, 64).create(1, 1024, 1024).create(1, 1024, 1024).create(2, 1024, 1024).copy(1, 1, [0, 0, 1024, 1024], [[0, 8]]).copy(1, 2, [0, 0, 9, 9], [[0, 8]]).remove(2).end(i).array);
    await settle();
    assert.equal(pixels(), 1024 * 1024);
  }
  // A copy to nowhere makes nothing.
  const made = canvases.size;
  renderer.apply(canvas, new Records().copy(1, 1, [0, 0, 1024, 1024], []).array);
  assert.equal(canvases.size, made);
  renderer.apply(canvas, new Records().close().array);
  assert.equal(pixels(), 0);
  // After a reset, or once the channel closed, all of it can be had again.
  for (const [name, over] of [['reset', r => r.reset(64, 64)], ['close', r => r.close()]]) {
    for (let round = 0; round < 3; round++) {
      const all = over(new Records()), at = round * limits.surfaces;
      for (let id = at; id < at + limits.surfaces; id++) { all.create(id, 8, 8); if (id - at < limits.decoders) all.avc420(id, [0, 0, 8, 8], key); }
      renderer.apply(canvas, all.array); await settle();
      assert.equal(pixels(), limits.surfaces * 64, name); assert.equal(alive(), limits.decoders, name);
    }
  }
  renderer.close();
});

test('the records of a batch are counted, with their rectangles and points', () => {
  const start = () => new Records().reset(64, 64).create(1, 8, 8).create(2, 8, 8);
  const points = Array.from({ length: limits.items }, () => [1, 1]), rects = points.map(() => [0, 0, 1, 1]);
  const full = limits.commands / limits.items;
  const cases = {
    'records': [r => { for (let i = 0; i < limits.commands - 3; i++) r.evict(0); }, r => r.evict(0)],
    'rectangles': [r => { for (let i = 0; i < full - 1; i++) r.fill(1, rects); }, r => r.fill(1, rects)],
    'points': [r => { for (let i = 0; i < full - 1; i++) r.copy(1, 2, [0, 0, 1, 1], points); }, r => r.fromCache(1, 2, points)]
  };
  for (const [name, [most, more]] of Object.entries(cases)) {
    let { renderer, canvas } = fresh();
    const records = start(); most(records);
    renderer.apply(canvas, records.array);
    renderer.close();
    ({ renderer, canvas } = fresh());
    more(records);
    assert.throws(() => renderer.apply(canvas, records.array), /too many graphics records/, name);
    renderer.close();
  }
});

test('a long batch leaves the page its turns, and is drawn whole and in order', async () => {
  const { renderer, canvas } = fresh();
  const real = performance.now.bind(performance);
  // Each drawing takes a millisecond of this clock.
  let clock = 0; performance.now = () => clock;
  const slow = Context.prototype.fillRect; Context.prototype.fillRect = function (...a) { clock += 1; slow.apply(this, a); };
  // The clock at each turn the page is given.
  const Channel = globalThis.MessageChannel, turns = [];
  globalThis.MessageChannel = class extends Channel { constructor() { super(); turns.push(clock); } };
  try {
    const records = new Records().reset(64, 64).create(1, 64, 64).map(1);
    for (let i = 0; i < 1000; i++) records.fill(1, [[i % 64, 0, i % 64 + 1, 1]]);
    log.length = 0;
    renderer.apply(canvas, records.end(1).array);
    const first = log.filter(([did]) => did === 'fillRect').length;
    assert.ok(first > 40 && first < 60, `${first} fills before the page's first turn`);
    // What comes meanwhile waits its turn too.
    renderer.apply(canvas, new Records().bitmap(1, [0, 0, 1, 1], [1, 2, 3, 4]).end(2).array);
    assert.equal(log.some(([did]) => did === 'putImageData'), false);
    for (let i = 0; i < 200 && renderer.stats.frames < 2; i++) await settle();
    const fills = log.filter(([did, x, y, w]) => did === 'fillRect' && w === 1);
    assert.deepEqual(fills.map(([, x]) => x), Array.from({ length: 1000 }, (_, i) => i % 64));
    assert.ok(log.findIndex(([did]) => did === 'putImageData') > log.lastIndexOf(fills.at(-1)));
    assert.ok(turns.length >= 18 && turns.every((at, i) => at - (turns[i - 1] ?? 0) <= limits.turnMs + 2), `the page's turns: ${turns}`);
    // One the page ends meanwhile draws nothing more, and makes nothing.
    renderer.apply(canvas, records.create(2, 64, 64).fill(2, [[0, 0, 9, 9]]).array);
    renderer.close();
    const drawn = log.length, made = canvases.size; await settle(20);
    assert.equal(log.length, drawn); assert.equal(canvases.size, made);
  } finally { performance.now = real; Context.prototype.fillRect = slow; globalThis.MessageChannel = Channel; }
});

test('changed rectangles are kept up to a number, then as one box', async () => {
  const { renderer, canvas } = fresh();
  const drawn = [], draw = Context.prototype.drawImage;
  Context.prototype.drawImage = function (...a) { if (this === canvas.ctx) drawn.push(a.slice(5)); };
  try {
    const spots = n => Array.from({ length: n }, (_, i) => [i, i, i + 1, i + 1]);
    renderer.apply(canvas, new Records().reset(512, 512).create(1, 512, 512).map(1).end(1).array);
    assert.deepEqual(drawn.splice(0), [[0, 0, 512, 512]], 'a mapped surface is drawn whole');
    renderer.apply(canvas, new Records().fill(1, spots(limits.rects)).end(2).array);
    assert.deepEqual(drawn.splice(0), spots(limits.rects).map(([l, t]) => [l, t, 1, 1]));
    renderer.apply(canvas, new Records().fill(1, spots(limits.rects + 1).map(spot => spot.map(at => at + 100))).array);
    renderer.apply(canvas, new Records().fill(1, [[200, 90, 210, 300]]).end(3).array);
    assert.deepEqual(drawn.splice(0), [[100, 90, 110, 210]]);
    renderer.apply(canvas, new Records().fill(1, [...spots(limits.rects + 1).map(spot => spot.map(at => at + 100)), [50, 120, 60, 130]]).end(3).array);
    assert.deepEqual(drawn.splice(0), [[50, 100, 99 + limits.rects + 2 - 50, limits.rects + 1]]);
    renderer.apply(canvas, new Records().fill(1, [[5, 5, 6, 6]]).end(4).array);
    assert.deepEqual(drawn.splice(0), [[5, 5, 1, 1]], 'the box is drawn once');
    // A surface nobody sees marks nothing until it is mapped.
    renderer.apply(canvas, new Records().create(2, 32, 32).fill(2, spots(10)).end(5).map(2).end(6).array);
    assert.deepEqual(drawn.splice(0), [[0, 0, 32, 32]]);
    // Mapped to another size, it is drawn at that size, up to the largest desktop.
    renderer.apply(canvas, new Records().scaled(2, 64, 16).end(7).array);
    assert.deepEqual(drawn.splice(0), [[0, 0, 64, 16]]);
    for (const [w, h] of [[limits.width + 1, 16], [16, limits.height + 1], [0, 16], [16, 0], [0xffffffff, 0xffffffff]]) renderer.apply(canvas, new Records().scaled(2, w, h).end(8).array);
    assert.deepEqual(drawn, []);
  } finally { Context.prototype.drawImage = draw; }
  await settle();
});

test('a picture that never comes holds up so much and no more', async () => {
  holding = true;
  try {
    const start = r => r.reset(64, 64).create(1, 64, 64).map(1).avc420(1, [0, 0, 64, 64], key);
    // Past a batch's worth of bytes behind it the session waits, but not for
    // ever; past the limit the desktop ends.
    let { renderer, canvas } = fresh();
    renderer.apply(canvas, start(new Records()).array);
    const big = new Uint8Array(8 + limits.bytes / 4); const note = new Records().u8(15).u32(big.length - 5).array; big.set(note);
    let waited = 0, batches = 0;
    assert.throws(() => { for (; batches < 100; batches++) if (renderer.apply(canvas, big)) waited++; }, /too much behind/);
    assert.equal(batches, limits.held / limits.bytes * 4 - 1); assert.equal(waited, batches - 3);
    renderer.close();
    // Commands weigh more than their bytes.
    ({ renderer, canvas } = fresh());
    renderer.apply(canvas, start(new Records()).array);
    const small = new Uint8Array(3 * 100_000); for (let i = 0; i < small.length; i += 3) small[i] = 9;
    batches = 0;
    assert.throws(() => { for (; batches < 1000; batches++) renderer.apply(canvas, small); }, /too much behind/);
    assert.ok(batches < 45, `${batches} batches of 100,000 records behind`);
    renderer.close();
    // Pictures behind it are counted as well.
    ({ renderer, canvas } = fresh());
    const many = start(new Records()); for (let i = 1; i < limits.pictures; i++) many.avc420(1, [0, 0, 64, 64], key);
    renderer.apply(canvas, many.array);
    assert.throws(() => renderer.apply(canvas, new Records().avc420(1, [0, 0, 64, 64], key).array), /too many pictures/);
    renderer.close();
    // The wait ends by itself, and is counted.
    ({ renderer, canvas } = fresh());
    const wait = renderer.apply(canvas, start(new Records()).end(1).end(2).end(3).end(4).array);
    assert.ok(wait instanceof Promise); await wait;
    assert.equal(renderer.stats.stalls, 1);
    const last = renderer.apply(canvas, new Records().end(5).array);
    renderer.close(); await last;
    assert.equal(renderer.stats.stalls, 1, 'the end of the desktop ends the wait');
  } finally { holding = false; }
});

// Windows as the module drives it: a batch for each frame, and the next only
// once the page has answered.
test('a decoder that stands still is waited for, and ends the desktop only after long', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const rest = () => new Promise(resolve => setImmediate(resolve));
  // Sends frames until one is not answered within the wait of an ordinary one.
  const until = async (renderer, canvas) => {
    renderer.apply(canvas, new Records().reset(64, 64).create(1, 64, 64).map(1).array);
    for (let sent = 1; sent < 100; sent++) {
      const wait = renderer.apply(canvas, new Records().avc420(1, [0, 0, 64, 64], key).end(sent).array);
      if (!wait) continue;
      let state = 'waits'; wait.then(() => { state = 'on'; }, error => { state = error.message; });
      t.mock.timers.tick(limits.waitMs); await rest();
      if (state === 'waits') return { sent, state: () => state };
    }
    assert.fail('the session never waited for the drawing');
  };
  try {
    // It gives nothing for some seconds, and then all it owes.
    holding = true; owed.length = 0;
    let { renderer, canvas } = fresh();
    let far = await until(renderer, canvas);
    assert.equal(far.sent, limits.picturesFar);
    t.mock.timers.tick(limits.stuckMs - limits.waitMs - 1); await rest();
    assert.equal(far.state(), 'waits', 'the desktop did not wait for the drawing'); assert.equal(renderer.stats.stuck, false);
    holding = false; for (const give of owed.splice(0)) give();
    await rest(); await rest();
    assert.equal(far.state(), 'on'); assert.equal(renderer.stats.frames, far.sent); assert.equal(renderer.stats.errors, 0);
    t.mock.timers.tick(limits.stuckMs); await rest();
    assert.equal(renderer.stats.stuck, false, 'a wait that is over still ended the desktop');
    assert.equal(renderer.apply(canvas, new Records().avc420(1, [0, 0, 64, 64], key).end(99).array), undefined);
    renderer.close();
    // It gives nothing any more.
    holding = true;
    ({ renderer, canvas } = fresh());
    far = await until(renderer, canvas);
    t.mock.timers.tick(limits.stuckMs - limits.waitMs); await rest();
    assert.equal(far.state(), 'nothing was drawn'); assert.equal(renderer.stats.stuck, true);
    renderer.close();
    // The same for what waits in bytes, and the end of the desktop ends it.
    ({ renderer, canvas } = fresh());
    renderer.apply(canvas, new Records().reset(64, 64).create(1, 64, 64).map(1).avc420(1, [0, 0, 64, 64], key).array);
    const big = new Uint8Array(limits.bytes); big.set(new Records().u8(15).u32(big.length - 5).array);
    let last, state = 'waits';
    for (let i = 0; i * limits.bytes <= limits.heldFar; i++) last = renderer.apply(canvas, big);
    last.then(() => { state = 'on'; });
    t.mock.timers.tick(limits.stuckMs - 1); await rest();
    assert.equal(state, 'waits', 'the session did not wait for the bytes behind it');
    renderer.close(); await rest();
    assert.equal(state, 'on'); t.mock.timers.tick(limits.stuckMs); await rest(); assert.equal(renderer.stats.stuck, false);
  } finally { holding = false; }
});

test('a session that caught up goes on at once', async () => {
  const { renderer, canvas } = fresh();
  const start = new Records().reset(64, 64).create(1, 64, 64).map(1);
  for (let i = 0; i < 6; i++) start.avc420(1, [0, 0, 64, 64], key).end(i);
  const wait = renderer.apply(canvas, start.array);
  assert.ok(wait instanceof Promise); await wait;
  assert.ok(renderer.stats.frames >= 5); assert.equal(renderer.stats.stalls, 0);
  // Pictures drawn are off the count.
  for (let i = 0; i < 3 * limits.pictures; i++) await renderer.apply(canvas, new Records().avc420(1, [0, 0, 64, 64], key).end(i).array);
  await settle();
  assert.equal(pictures.size, 0, 'a picture was not closed'); assert.equal(renderer.stats.errors, 0);
  // Bytes drawn are off the count: three times what may wait passes through.
  const big = new Uint8Array(limits.bytes); big.set(new Records().u8(15).u32(big.length - 5).array);
  for (let i = 0; i < 3 * limits.held / limits.bytes; i++) { await renderer.apply(canvas, big); await settle(); }
  assert.equal(renderer.stats.stalls, 0);
  renderer.close();
});

test('a session waits for the bytes behind it, whatever frames were drawn', async () => {
  holding = true; owed.length = 0;
  const { renderer, canvas } = fresh();
  try {
    const video = r => r.avc420(1, [0, 0, 64, 64], key), big = new Uint8Array(limits.bytes / 2 + 100); big.set(new Records().u8(15).u32(big.length - 5).array);
    renderer.apply(canvas, video(new Records().reset(64, 64).create(1, 64, 64).map(1)).end(1).array);
    renderer.apply(canvas, video(new Records()).array);
    assert.equal(renderer.apply(canvas, big), undefined);
    let on = false; const wait = renderer.apply(canvas, big); wait.then(() => { on = true; });
    owed.shift()(); await settle(20);
    assert.equal(renderer.stats.frames, 1); assert.equal(on, false, 'the first frame let the session go on');
    owed.shift()(); await settle();
    assert.equal(on, true); assert.equal(renderer.stats.stalls, 0);
  } finally { holding = false; }
  renderer.close();
});

test('video decoders are few, those on their way out too', async () => {
  const video = (r, id) => r.create(id, 64, 64).avc420(id, [0, 0, 64, 64], key);
  let { renderer, canvas } = fresh();
  const most = new Records().reset(64, 64); for (let id = 0; id < limits.decoders; id++) video(most, id);
  renderer.apply(canvas, most.array);
  assert.throws(() => renderer.apply(canvas, video(new Records(), 9).array), /too many video streams/);
  renderer.close(); await settle();
  assert.equal(alive(), 0); assert.equal(pictures.size, 0);
  holding = true;
  try {
    ({ renderer, canvas } = fresh());
    const again = new Records().reset(64, 64);
    for (let i = 0; i < limits.pictures; i++) video(again, 1);
    renderer.apply(canvas, again.array);
    assert.equal(alive(), limits.decoders + 1);
    await settle();
    // The pictures of those that had to go hold nothing up.
    assert.equal(renderer.stats.errors, 0); assert.equal(renderer.stats.skipped, 0);
    renderer.close();
    assert.equal(alive(), 0, 'one that is still busy ends with the desktop');
  } finally { holding = false; }
});

test('a decoder that ends with a picture owed holds nothing up', async () => {
  holding = true;
  const { renderer, canvas } = fresh();
  try { renderer.apply(canvas, new Records().reset(64, 64).create(1, 64, 64).map(1).avc420(1, [0, 0, 64, 64], key).array); } finally { holding = false; }
  renderer.apply(canvas, new Records().remove(1).end(1).array);
  await settle();
  assert.equal(renderer.stats.frames, 1); assert.equal(alive(), 0);
  // A picture that comes after the end is closed all the same.
  renderer.apply(canvas, new Records().create(1, 64, 64).avc420(1, [0, 0, 64, 64], key).array);
  assert.equal(pictures.size, 1); renderer.close(); await settle();
  assert.equal(pictures.size, 0);
});

test('a decoder that fails holds nothing up, and the next picture starts another', async () => {
  const { renderer, canvas } = fresh();
  holding = true;
  try { renderer.apply(canvas, new Records().reset(64, 64).create(1, 64, 64).map(1).avc420(1, [0, 0, 64, 64], key).end(1).array); } finally { holding = false; }
  const failed = decoders.at(-1); failed.state = 'closed'; failed.error(new Error('synthetic'));
  await settle();
  assert.equal(renderer.stats.frames, 1); assert.equal(renderer.stats.errors, 1);
  renderer.apply(canvas, new Records().avc420(1, [0, 0, 64, 64], key).end(2).array);
  await settle();
  assert.equal(renderer.stats.decoded, 1); assert.equal(renderer.stats.frames, 2); assert.equal(alive(), 1);
  renderer.close();
});

test('the end closes the pictures nobody will draw, and draws nothing more', async () => {
  const { renderer, canvas } = fresh();
  holding = true;
  try { renderer.apply(canvas, new Records().reset(64, 64).create(1, 64, 64).create(2, 64, 64).map(1).avc420(1, [0, 0, 64, 64], key).create(3, 64, 64).fill(3, [[0, 0, 9, 9]]).array); } finally { holding = false; }
  // The second stream's picture is there, behind the first's.
  renderer.apply(canvas, new Records().avc420(2, [0, 0, 64, 64], key).array);
  await settle();
  assert.equal(pictures.size, 1);
  const drawn = log.length, made = canvases.size;
  renderer.close(); await settle();
  assert.equal(pictures.size, 0, 'a picture was left open');
  assert.equal(log.length, drawn); assert.equal(canvases.size, made);
});

test('an ended desktop takes no more records, nor another canvas', () => {
  const { renderer, canvas } = fresh();
  assert.throws(() => renderer.apply({}, new Records().reset(64, 64).array), /refused/);
  assert.throws(() => renderer.apply(canvas, [1, 2, 3]), /refused/);
  assert.throws(() => renderer.apply(canvas, new Uint8Array(limits.bytes + 1)), /refused/);
  renderer.close();
  assert.throws(() => renderer.apply(canvas, new Records().reset(64, 64).array), /ended/);
});

test('H.264 is read as Annex B, its codec from its own SPS', () => {
  const data = Uint8Array.from([0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xaa, 0, 0, 1, 0x68, 0xbb, 0, 0, 1, 0x65, 0x88, 0, 0, 1, 0x41]);
  const units = nalUnits(data);
  assert.deepEqual(units.map(([type]) => type), [7, 8, 5]);
  assert.equal(avcCodec(data, units), 'avc1.640028');
  assert.equal(avcCodec(Uint8Array.from([0, 0, 1, 0x41]), nalUnits(Uint8Array.from([0, 0, 1, 0x41]))), 'avc1.640033');
  assert.deepEqual(nalUnits(Uint8Array.from([0, 0, 1])), []);
  // A picture is read as far as its first slice, and no further than a number of units.
  const units7 = new Uint8Array(4 * 1000); for (let i = 0; i < units7.length; i += 4) units7.set([0, 0, 1, 7], i);
  assert.equal(nalUnits(units7).length, limits.units);
});
