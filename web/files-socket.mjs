// The Files page's one way to the server (ADR 0011): a one-use lease from
// /api/remote/files, then the Files socket. Operations go one at a time;
// opening a folder goes ahead of transfers that are still waiting. Every
// reply is checked before the page sees it.

import { endingMessage, remoteErrorMessage } from './remote.mjs';
import { opening } from './opening.mjs';
import { pageKey } from './page-key.mjs';
import { watchConnection, cutOff, lostMessage } from './connection.mjs';

const CHUNK = 32 * 1024;
const MAX_FILE = 2 * 1024 ** 3;
const MAX_ENTRIES = 10000;
// Upload bytes the socket may hold before the page waits for it to drain.
const QUEUED = 1024 * 1024;
const kinds = new Set(['dir', 'file', 'link', 'other']);
const reasons = new Set(['exists', 'missing', 'denied', 'not-empty', 'too-large', 'not-allowed', 'failed', 'cancelled', 'not-kept', 'in-part']);

async function api(path, method = 'GET', body = undefined, csrf = '') {
  const response = await fetch(path, { method, headers: { 'Content-Type': 'application/json', 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': pageKey(), 'X-Keybash-CSRF': csrf }, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) });
  if (response.status === 503 && response.headers.get('X-Keybash-Capacity') === 'full') throw Object.assign(new Error('capacity'), { code: 'capacity' });
  if (response.status === 429) throw Object.assign(new Error('rate'), { code: 'rate' });
  if (!response.ok || response.headers.get('Content-Type') !== 'application/json; charset=utf-8') throw new Error('refused');
  const text = await response.text();
  if (text.length > 8192) throw new Error('response limit');
  return JSON.parse(text);
}

// Beside the server's words, four of this page's own: 'ended', the session
// ended before this was answered; 'unsent', it had not been asked for yet;
// 'unreadable', a file on this computer could not be read to its end; and
// 'short', a download stopped before the size it was announced with.
const fail = reason => Object.assign(new Error(reason), { reason });
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

// Fails for a file on this computer that changed since it was chosen, or went
// away: as far as its first piece shows it, before the server is asked.
export async function unchanged(file) {
  const reader = file.stream().getReader();
  try { if ((await reader.read()).value?.length > file.size) throw new Error('longer than it was'); } finally { reader.cancel().catch(() => {}); }
}

function entryOK(entry) {
  return entry && typeof entry === 'object' && typeof entry.readable === 'boolean' && typeof entry.name === 'string' &&
    (entry.readable ? entry.name.length > 0 && entry.name.length <= 255 : entry.name === '') &&
    kinds.has(entry.kind) && (entry.target === undefined || (entry.kind === 'link' && (entry.target === 'dir' || entry.target === 'file'))) &&
    Number.isSafeInteger(entry.size) && entry.size >= 0 && Number.isSafeInteger(entry.time) && entry.time >= 0;
}

export async function openFiles(account, { ended, quiet, back }) {
  if (!/^[a-f0-9]{32}$/.test(account)) throw new Error('This page does not name an account.');
  let csrf, lease;
  try {
    const session = await api('/api/session');
    if (session.stage !== 'ready' || !/^[A-Za-z0-9_-]{43}$/.test(session.csrf ?? '')) throw new Error('session refused');
    csrf = session.csrf;
    const granted = await api('/api/remote/files', 'POST', { account }, csrf);
    if (!/^[A-Za-z0-9_-]{43}$/.test(granted.lease ?? '')) throw new Error('lease refused');
    lease = granted.lease;
  } catch (error) {
    throw new Error(remoteErrorMessage(error));
  }

  const socket = new WebSocket(`${location.origin.replace('https:', 'wss:')}/api/remote/files-socket`);
  socket.binaryType = 'arraybuffer';
  let nextID = 1;
  let expected = 1; // the next download frame's sequence
  let current = null; // the operation in flight
  const waiting = [];
  let closed = false;
  let why = null;
  let watch = null; // once the session is open
  // This page closes the socket itself.
  let parting = false;
  const close = () => { parting = true; socket.close(); };

  const finish = (operation, error, value) => {
    if (current === operation) current = null;
    if (error) operation.reject(error); else operation.resolve(value);
    pump();
  };
  function pump() {
    if (current || closed || !waiting.length) return;
    const at = waiting.findIndex(operation => operation.message.type === 'list');
    current = waiting.splice(at >= 0 ? at : 0, 1)[0];
    current.start();
  }
  function run(message, extra = {}) {
    return new Promise((resolve, reject) => {
      if (closed) { reject(fail('unsent')); return; }
      const operation = { message: { ...message, id: nextID++ }, resolve, reject, entries: [], parts: [], received: 0, ...extra };
      operation.start = () => {
        if (operation.signal?.aborted) { finish(operation, fail('cancelled')); return; }
        socket.send(JSON.stringify(operation.message));
        operation.started?.();
        operation.signal?.addEventListener('abort', () => cancel(operation), { once: true });
      };
      waiting.push(operation);
      pump();
    });
  }

  // The server lets go of what it holds for the operation, then answers.
  function cancel(operation) {
    if (current !== operation || closed || operation.cancelled) return;
    operation.cancelled = true;
    socket.send(JSON.stringify({ type: 'cancel', id: operation.message.id }));
  }

  // The file is read as one stream, to its real end, and its last piece goes only
  // once all of it was read and is as long as the server was told. A file that
  // changed since it was chosen is thus never left there in part: Chrome and
  // Safari refuse to read it, and Firefox reads what is there now, past the size
  // the file had, which a slice of it would hide.
  async function sendFile(operation) {
    const { file, message: { size } } = operation, reader = file.stream().getReader(), piece = new Uint8Array(CHUNK);
    // After a cancel, which is already on its way, nothing more is sent.
    const over = () => closed || current !== operation || operation.failed || operation.signal?.aborted;
    let held = 0, sent = 0;
    const send = async () => {
      while (socket.bufferedAmount > QUEUED) { await wait(15); if (over()) return false; }
      socket.send(piece.subarray(0, held));
      sent += held; held = 0;
      operation.progress?.(sent);
      return true;
    };
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (over()) return;
        if (done) break;
        if (sent + held + value.length > size) throw new Error('longer than it was');
        for (let at = 0; at < value.length;) {
          if (held === CHUNK && !await send()) return;
          const n = Math.min(CHUNK - held, value.length - at);
          piece.set(value.subarray(at, at + n), held);
          held += n; at += n;
        }
      }
      if (sent + held !== size) throw new Error('shorter than it was');
      if (held) await send();
    } catch {
      if (!over()) { operation.unreadable = true; cancel(operation); }
    } finally {
      reader.cancel().catch(() => {});
    }
  }

  function message(data) {
    if (data.type === 'ended') { why = endingMessage(data.reason); close(); return; }
    const operation = current;
    if (!operation || data.id !== operation.message.id) { close(); return; }
    switch (data.type) {
      case 'entries':
        if (operation.message.type !== 'list' || !Array.isArray(data.entries) || !data.entries.every(entryOK) || operation.entries.length + data.entries.length > MAX_ENTRIES) { close(); return; }
        operation.entries.push(...data.entries);
        return;
      case 'file':
        if (operation.message.type !== 'get' || operation.accepted || !Number.isSafeInteger(data.size) || data.size < 0 || data.size > MAX_FILE) { close(); return; }
        operation.accepted = true;
        operation.size = data.size;
        return;
      case 'accept':
        if (!['put', 'replace'].includes(operation.message.type) || operation.accepted) { close(); return; }
        operation.accepted = true;
        sendFile(operation);
        return;
      case 'done':
        if (operation.message.type === 'list') {
          if (typeof data.path !== 'string' || !data.path.startsWith('/') || data.path.length > 4096) { close(); return; }
          finish(operation, null, { path: data.path, entries: operation.entries });
        } else if (operation.message.type === 'get') {
          if (!operation.accepted || data.size !== operation.received) { close(); return; }
          // A file that grew meanwhile is whole up to where it was read; one
          // that ended before its size is not, and is never handed over.
          if (operation.received < operation.size) { finish(operation, fail('short')); return; }
          finish(operation, null, new Blob(operation.parts));
        } else finish(operation, null);
        return;
      case 'failed':
        if (!reasons.has(data.reason)) { close(); return; }
        operation.failed = true;
        finish(operation, fail(operation.unreadable ? 'unreadable' : data.reason));
        return;
    }
    close();
  }

  function chunk(buffer) {
    // Every frame is acknowledged in order, even one for a download that was
    // just cancelled, so the window stays honest.
    if (buffer.byteLength <= 4 || buffer.byteLength > 4 + CHUNK) { close(); return; }
    const sequence = new DataView(buffer).getUint32(0);
    if (sequence !== expected) { close(); return; }
    expected += 1;
    socket.send(JSON.stringify({ type: 'ack', sequence }));
    const operation = current;
    if (!operation || operation.message.type !== 'get' || !operation.accepted) return;
    operation.received += buffer.byteLength - 4;
    if (operation.received > MAX_FILE) { close(); return; }
    operation.parts.push(new Uint8Array(buffer, 4));
    operation.progress?.(operation.received);
  }

  return new Promise((resolve, reject) => {
    let ready = false;
    const timer = setTimeout(close, 15000);
    // The end: once, whether the socket closed or the connection was lost.
    const over = lost => {
      if (closed) return;
      clearTimeout(timer); watch?.stop();
      closed = true;
      const message = lost ? lostMessage : why ?? 'The connection to the server closed.';
      current?.reject(fail('ended'));
      for (const operation of waiting.splice(0)) operation.reject(fail('unsent'));
      current = null;
      if (ready) ended(message, { lost }); else reject(new Error(message));
    };
    socket.onopen = () => { opening.made(3); socket.send(JSON.stringify({ csrf, lease })); };
    socket.onmessage = event => {
      if (closed || watch?.heard(event.data)) return;
      if (typeof event.data !== 'string') {
        if (!ready) { close(); return; }
        chunk(event.data);
        return;
      }
      let data;
      try { data = event.data.length <= 1024 * 1024 ? JSON.parse(event.data) : null; } catch { data = null; }
      if (!data || typeof data !== 'object' || typeof data.type !== 'string') { close(); return; }
      if (ready) { message(data); return; }
      if (data.type === 'ended') { why = endingMessage(data.reason); close(); return; }
      if (data.type !== 'ready' || !['download', 'both'].includes(data.mode) || typeof data.server !== 'string' || typeof data.account !== 'string' || typeof data.host !== 'string' ||
          data.server.length > 160 || data.account.length > 128 || data.host.length > 253 ||
          (data.system !== undefined && (typeof data.system !== 'string' || !/^[a-z]{1,32}$/.test(data.system)))) { close(); return; }
      ready = true;
      clearTimeout(timer);
      watch = watchConnection({ quiet, back, lost: () => { over(true); close(); } });
      resolve({
        // The mark is only a name; the page draws it from its own table.
        server: { name: data.server, address: data.host, system: data.system ?? '' },
        account: data.account,
        mode: data.mode,
        // Disconnect: the person ended it, and the page says so.
        close: () => { why = 'You disconnected.'; close(); },
        list: path => run({ type: 'list', path }),
        mkdir: path => run({ type: 'mkdir', path }),
        rename: (path, to) => run({ type: 'rename', path, to }),
        // started is called when the operation's turn comes.
        remove: (path, { started } = {}) => run({ type: 'remove', path }, { started }),
        rmdir: (path, { started } = {}) => run({ type: 'rmdir', path }, { started }),
        download: (path, { signal, started, progress } = {}) => run({ type: 'get', path }, { signal, started, progress }),
        upload: (path, file, { replace = false, signal, started, progress } = {}) => {
          if (file.size > MAX_FILE) return Promise.reject(fail('too-large'));
          return run({ type: replace ? 'replace' : 'put', path, size: file.size }, { file, signal, started, progress });
        },
      });
    };
    // The gateway says why before it closes a session, so an open one that is
    // cut off without a word lost its connection.
    socket.onclose = event => over(ready && !parting && cutOff(event));
  });
}
