import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pageKey, pageKeyMissing } from './page-key.mjs';

// storage is a browser's localStorage for one address; wrong replaces its
// ways to answer.
function storage(wrong = {}) {
  const held = new Map();
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: name => held.get(name) ?? null, setItem: (name, value) => { held.set(name, String(value)); }, ...wrong } });
  return held;
}
const refused = { status: 'no-storage' };

test('a page makes one key and keeps it', () => {
  const held = storage(), key = pageKey();
  assert.match(key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(key, 'base64url').length, 32);
  assert.equal(Buffer.from(key, 'base64url').toString('base64url'), key);
  assert.deepEqual([...held], [['keybash-page-key', key]]);
  for (let i = 0; i < 5; i++) assert.equal(pageKey(), key);
});

test('every browser makes its own', () => {
  const keys = new Set();
  for (let i = 0; i < 200; i++) { storage(); keys.add(pageKey()); }
  assert.equal(keys.size, 200);
});

test('the key is read each time, so tabs come to one', () => {
  const held = storage(), mine = pageKey();
  const other = Buffer.alloc(32, 7).toString('base64url');
  held.set('keybash-page-key', other);
  assert.notEqual(mine, other);
  assert.equal(pageKey(), other);
});

test('what is no key is replaced', () => {
  const key = Buffer.alloc(32, 7).toString('base64url');
  for (const wrong of ['', 'short', key + 'A', key + '=', ' ' + key, key + '\n', key.slice(0, 42), key.slice(0, 42) + 'B', '+'.repeat(43), 'ş'.repeat(43), 'null']) {
    const held = storage();
    held.set('keybash-page-key', wrong);
    const now = pageKey();
    assert.notEqual(now, wrong);
    assert.equal(Buffer.from(now, 'base64url').length, 32);
    assert.equal(held.get('keybash-page-key'), now);
  }
});

test('a browser that keeps nothing gives no key', () => {
  storage({ setItem: () => {} });
  assert.throws(pageKey, refused);
  storage({ setItem: () => { throw new Error('quota'); } });
  assert.throws(pageKey, refused);
  storage({ getItem: () => { throw new Error('denied'); } });
  assert.throws(pageKey, refused);
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, get: () => { throw new Error('denied'); } });
  assert.throws(pageKey, refused);
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: null });
  assert.throws(pageKey, refused);
  assert.match(pageKeyMissing, /site data/);
});
