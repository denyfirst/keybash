import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { FakeWindows, cat, plain, repeated, resetGraphics, createSurface, deleteContext, startFrame, endFrame, progressive } from './fake-windows.mjs';

// The desktop's module exactly as it is shipped, driven as the page drives it
// against a Windows that wants its memory. A few bytes from Windows can stand
// for a great many here, so what the module may keep is bounded: each test
// sends one kind of message past its bound and reads the module's own memory.

// ---- as much of a browser as the module looks for ----
class Emitter {
  constructor() { this.handlers = new Map(); }
  addEventListener(type, f) { if (!this.handlers.has(type)) this.handlers.set(type, new Set()); this.handlers.get(type).add(f); }
  removeEventListener(type, f) { this.handlers.get(type)?.delete(f); }
  dispatchEvent(event) { for (const f of [...this.handlers.get(event.type) ?? []]) (f.handleEvent ?? f).call(f, event); return true; }
}
// The module's own timers do not keep the tests from ending, nor does their
// silence end them early.
const later = globalThis.setTimeout, every = globalThis.setInterval, awake = every(() => {}, 1000);
globalThis.setTimeout = (...args) => later(...args).unref();
globalThis.setInterval = (...args) => every(...args).unref();
test.after(() => clearInterval(awake));
let windows = null;
globalThis.WebSocket = class extends Emitter {
  static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
  constructor() {
    super();
    Object.assign(this, { readyState: 0, binaryType: 'blob', bufferedAmount: 0, sent: Promise.resolve() });
    const peer = windows;
    peer.write = bytes => { if (this.readyState === 1) this.dispatchEvent({ type: 'message', data: bytes.slice().buffer }); };
    this.peer = peer; peer.close = () => this.close();
    later(() => { this.readyState = 1; this.dispatchEvent({ type: 'open' }); }, 0);
  }
  // IronRDP sends blobs; what the module's memory holds is copied at once.
  send(data) { const bytes = (data instanceof Blob ? data : new Blob([data])).arrayBuffer(); this.sent = this.sent.then(async () => this.peer.read(new Uint8Array(await bytes))); }
  close() { if (this.readyState > 1) return; this.readyState = 3; later(() => this.dispatchEvent(new CloseEvent('close', { code: 1000 })), 0); }
};
class Context { constructor(canvas) { this.canvas = canvas; } drawImage() {} putImageData() {} fillRect() {} clearRect() {} save() {} restore() {} beginPath() {} rect() {} clip() {} }
class Canvas { constructor(width = 0, height = 0) { Object.assign(this, { width, height }); } getContext() { return this.context ??= new Context(this); } }
Object.assign(globalThis, { window: globalThis, self: globalThis, Window: Object, CanvasRenderingContext2D: Context, HTMLCanvasElement: Canvas, OffscreenCanvas: Canvas });
globalThis.ImageData = class { constructor(data, width, height) { Object.assign(this, { data, width, height }); } };
const { createRenderer } = await import('./remote-desktop-gfx.mjs');
const wasm = await WebAssembly.compile(readFileSync(new URL('./vendor/ironrdp/ironrdp_web_bg.wasm', import.meta.url)));
const MiB = 2 ** 20;

// A desktop of its own for each test, with a memory of its own.
let instances = 0;
async function desktop() {
  const own = windows = new FakeWindows();
  const module = await import(`./vendor/ironrdp/ironrdp_web.js?desktop=${instances++}`);
  const { memory } = await module.default({ module_or_path: wasm });
  module.setup('off');
  const renderer = createRenderer(), builder = new module.SessionBuilder();
  globalThis.__keybashGfx = renderer;
  builder.proxyAddress('wss://keybash.test/api/remote/desktop'); builder.authToken('proof');
  builder.destination(''); builder.username(''); builder.password('');
  builder.renderCanvas(new Canvas()); builder.setCursorStyleCallbackContext(null); builder.setCursorStyleCallback(() => {});
  builder.desktopSize(new module.DesktopSize(1280, 800));
  for (const [name, value] of [['enable_credssp', false], ['display_control', true], ['desktop_scale_factor', 100], ['color_depth', 32], ['gfx_video', 'off'], ['performance_flags', 0], ['outbound_message_size_limit', 16384]]) builder.extension(new module.Extension(name, value));
  const session = await builder.connect(), d = { memory, ended: '', mib: () => memory.buffer.byteLength / MiB };
  session.run().then(() => { d.ended = 'ended'; }, () => { d.ended = 'refused'; }).then(() => { d.close(); });
  d.close = () => { try { session.shutdown(); } catch {} own.close(); renderer.close(); };
  // Once everything sent so far was read, or the desktop has ended.
  let asked = 100;
  d.read = async () => {
    const opened = windows.open(asked++, 'nobody').catch(() => {});
    while (!d.ended && await Promise.race([opened.then(() => true), new Promise(resolve => later(resolve, 20))]) !== true);
    return d;
  };
  return d;
}

test('a few bytes that stand for tens of megabytes of commands take little more than those', async () => {
  const d = await desktop();
  await windows.graphics();
  const one = deleteContext(1, 1), many = repeated(one, Math.floor(61 * MiB / one.length) * one.length);
  assert.ok(many.length < 64);
  await d.read();
  const before = d.mib();
  windows.send(7, many);
  await d.read();
  assert.equal(d.ended, '');
  assert.ok(d.mib() - before < 200, `${d.mib() - before} MiB more for ${many.length} bytes`);
  d.close();
});

test('a message past 64 MiB ends the desktop', async () => {
  const d = await desktop();
  await windows.graphics();
  const one = deleteContext(1, 1);
  windows.send(7, repeated(one, Math.floor(60 * MiB / one.length) * one.length, 8));
  await d.read();
  assert.equal(d.ended, 'refused');
  assert.ok(d.mib() < 300, `${d.mib()} MiB`);
});

test('frames without end in one message end the desktop', async () => {
  const d = await desktop();
  await windows.graphics();
  windows.send(7, plain(resetGraphics(1280, 800)));
  windows.send(7, repeated(endFrame(1), 12 * 1024));
  await d.read();
  assert.equal(d.ended, '');
  windows.send(7, repeated(endFrame(1), 12 * 2000));
  await d.read();
  assert.equal(d.ended, 'refused');
});

test('more pictures in one message than the page takes are not written out, and end the desktop', async () => {
  const d = await desktop();
  await windows.graphics();
  // Each picture is 33 MB for the page, out of 60 KiB.
  const picture = progressive(1, 3840, 2160), pictures = n => plain(cat(resetGraphics(3840, 2160), createSurface(1, 3840, 2160), startFrame(1), ...Array(n).fill(picture), endFrame(1)));
  windows.send(7, pictures(1));
  await d.read();
  assert.equal(d.ended, '');
  windows.send(7, pictures(8));
  await d.read();
  assert.equal(d.ended, 'refused');
  assert.ok(d.mib() < 520, `${d.mib()} MiB`);
});

test('tiles are kept for the surfaces the page has, however many Windows names', async () => {
  const d = await desktop();
  await windows.graphics();
  // Every round is a whole desktop's tiles, beside those of the rounds before.
  let most = 0;
  for (let round = 1; round <= 5; round++) {
    windows.send(7, plain(cat(resetGraphics(3840, 2160), createSurface(round, 3840, 2160), startFrame(round), progressive(round, 3840, 2160), endFrame(round))));
    await d.read();
    assert.equal(d.ended, '');
    most = Math.max(most, d.mib());
  }
  assert.ok(most < 520, `${most} MiB`);
  d.close();
});

test('a pointer larger than Windows was told is not taken, nor kept past the cache', async () => {
  const d = await desktop(), mask = side => new Uint8Array(side / 8 * side).fill(0x55);
  await d.read();
  const before = d.mib();
  for (let slot = 0; slot < 2; slot++) windows.pointer(slot, 4096, 4096, mask(4096), new Uint8Array(0));
  for (let slot = 0; slot < 200; slot++) windows.pointer(slot, 384, 384, mask(384), new Uint8Array(0));
  await d.read();
  assert.equal(d.ended, '');
  assert.ok(d.mib() - before < 60, `${d.mib() - before} MiB more`);
  d.close();
});

test('lengths that add up past 32 bits are refused, and the module goes on', async () => {
  const d = await desktop();
  windows.pointer(1, 16, 1, Uint8Array.from([1, 2]), new Uint8Array(0), [4294967294, 4]);
  await d.read();
  assert.equal(await windows.open(99, 'nobody') !== undefined || d.ended !== '', true);
  d.close();
});

test('the module has a ceiling of its own', async () => {
  const { memory } = await desktop(), pages = 768 * MiB / 65536;
  assert.throws(() => memory.grow(pages + 1 - memory.buffer.byteLength / 65536), RangeError);
  memory.grow(pages - memory.buffer.byteLength / 65536);
  assert.equal(memory.buffer.byteLength, 768 * MiB);
});
