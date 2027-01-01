import { test } from 'node:test';
import assert from 'node:assert/strict';

// The Files page's socket without a browser: what an upload sends of a file on
// this computer, and what it does when that file is no longer the one that was
// chosen. Chrome and Safari refuse to read a changed file at all. Firefox reads
// what is there now and keeps saying the size the file had when it was chosen;
// `Now` is such a file.
const key = 'A'.repeat(43), account = 'a'.repeat(32), piece = 32 * 1024;
const bytes = (size, from = 0) => Uint8Array.from({ length: size }, (_, i) => (i * 31 + (i >> 8) + from) % 251);

class Now {
  constructor(was, now = was) { this.size = was.length; this.now = now; }
  slice(from, to) { return new Blob([this.now]).slice(from, Math.min(to, this.size)); }
  stream() { return new Blob([this.now]).stream(); }
}
class Refused {
  constructor(size) { this.size = size; }
  slice() { return { arrayBuffer: () => Promise.reject(new DOMException('changed', 'NotReadableError')) }; }
  stream() { return new ReadableStream({ pull(c) { c.error(new DOMException('changed', 'NotReadableError')); } }); }
}

// A server that takes one upload: it says done once it has the size it was told,
// and lets go of what it holds when the page cancels.
const server = { frames: [], held: 0, cancelled: 0 };
class Socket {
  constructor() { this.bufferedAmount = 0; setTimeout(() => this.onopen()); }
  say(message) { setTimeout(() => this.onmessage({ data: JSON.stringify(message) })); }
  close() { setTimeout(() => this.onclose({ code: 1000 })); }
  send(data) {
    if (typeof data !== 'string') {
      const frame = new Uint8Array(data);
      server.frames.push(frame); server.held += frame.length;
      server.during?.();
      if (server.held === this.asked.size) this.say({ type: 'done', id: this.asked.id });
      return;
    }
    const message = JSON.parse(data);
    if (message.lease) this.say({ type: 'ready', mode: 'both', server: 'files', account: 'alice', host: '192.0.2.1' });
    else if (message.type === 'put') {
      this.asked = message; this.say({ type: 'accept', id: message.id });
      if (!message.size) this.say({ type: 'done', id: message.id });
    } else if (message.type === 'cancel') { server.cancelled++; this.say({ type: 'failed', id: message.id, reason: 'cancelled' }); }
  }
}

const kept = new Map(), drawn = { dataset: {}, textContent: '', querySelector: () => drawn };
for (const [name, value] of Object.entries({
  document: { body: drawn, querySelector: () => drawn, getElementById: () => drawn, addEventListener() {} },
  location: { origin: 'https://keybash.test' }, WebSocket: Socket, localStorage: { getItem: name => kept.get(name) ?? null, setItem: (name, value) => kept.set(name, value) },
  fetch: async path => new Response(JSON.stringify(path === '/api/session' ? { stage: 'ready', csrf: key } : { lease: key }), { headers: { 'Content-Type': 'application/json; charset=utf-8' } })
})) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
const { openFiles, unchanged } = await import('./files-socket.mjs');

async function upload(file, during = null) {
  Object.assign(server, { frames: [], held: 0, cancelled: 0, during });
  const progress = [], session = await openFiles(account, { ended() {}, quiet() {}, back() {} });
  const answer = await session.upload('/srv/upload/file', file, { progress: sent => progress.push(sent) }).then(() => 'done', error => error.reason);
  session.close();
  return { answer, progress, sent: server.frames.flatMap(frame => [...frame]), ...server };
}

test('a file arrives whole, in pieces the server takes', async () => {
  for (const size of [0, 1, piece - 1, piece, piece + 1, 2 * piece, 200_001]) {
    const was = bytes(size), { answer, sent, frames, progress, cancelled } = await upload(new Now(was));
    assert.deepEqual([answer, cancelled], ['done', 0], `${size} bytes`);
    assert.equal(Buffer.compare(Buffer.from(sent), Buffer.from(was)), 0, `${size} bytes arrived otherwise`);
    assert(frames.every((frame, i) => frame.length === (i < frames.length - 1 ? piece : size - i * piece)), `${size} bytes: a piece of another size`);
    assert.equal(progress.at(-1) ?? 0, size);
  }
});

test('a file that changed since it was chosen never arrives in part', async () => {
  const size = 100_000, was = bytes(size);
  for (const [what, file] of Object.entries({
    'longer now': new Now(was, bytes(size + 1, 7)), 'much longer now': new Now(was, bytes(5 * size, 7)),
    'shorter now': new Now(was, bytes(size - 1, 7)), 'empty now': new Now(was, bytes(0)), 'refused by the browser': new Refused(size)
  })) {
    const { answer, held, cancelled } = await upload(file);
    assert.deepEqual([answer, cancelled], ['unreadable', 1], what);
    assert(held < size, `${what}: all of it was sent`);
  }
  // Asked before the server is: what was empty has no piece to hold back.
  await assert.rejects(unchanged(new Now(bytes(0), bytes(9)))); await assert.rejects(unchanged(new Refused(size)));
  await unchanged(new Now(was)); await unchanged(new Now(bytes(0)));
});

test('a file that grows while it is read is not called done', async () => {
  const size = 10 * piece, file = new Now(bytes(size));
  let read = 0;
  file.stream = () => new ReadableStream({ pull(c) { if (read < file.now.length) { c.enqueue(file.now.subarray(read, read + piece)); read += piece; } else c.close(); } });
  const { answer, held, cancelled } = await upload(file, () => { if (server.frames.length === 3) file.now = bytes(size + 5); });
  assert.deepEqual([answer, cancelled], ['unreadable', 1]);
  assert(held > 0 && held < size);
});
