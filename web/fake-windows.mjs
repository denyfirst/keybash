// A scripted Windows for the tests of the desktop's module (ironrdp.test.mjs)
// and of its page (desktop-page-browser-test.mjs): what the browser sees behind
// Keybash's proxy, from IronRDP's first message to an open desktop. It speaks
// as much of MS-RDPBCGR, MS-RDPEDYC and MS-RDPEGFX as those tests need, and
// writes whatever they tell it to, however hostile. No program ships it.

export const cat = (...parts) => {
  const list = parts.map(p => p instanceof Uint8Array ? p : Uint8Array.from(p));
  const all = new Uint8Array(list.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of list) { all.set(p, at); at += p.length; }
  return all;
};
export const u16 = v => [v & 0xff, v >>> 8 & 0xff];
export const u32 = v => [...u16(v & 0xffff), ...u16(v >>> 16)];
const be16 = v => [v >>> 8 & 0xff, v & 0xff];
const ascii = s => [...s].map(c => c.charCodeAt(0));
const base64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const der = (tag, body) => cat([tag], body.length < 128 ? [body.length] : [0x82, ...be16(body.length)], body);
const tpkt = body => cat([3, 0], be16(body.length + 4), body);
const x224 = body => tpkt(cat([2, 0xf0, 0x80], body));

// The channel everything but the drawing starts on, and Windows' own number.
const io = 1003, windowsUser = 1002, shareID = 0x103ea;
const onChannel = (channel, data) => x224(cat([0x68], be16(windowsUser - 1001), be16(channel), [0x70], be16(0x8000 | data.length), data));
const share = (type, body) => cat(u16(body.length + 6), u16(0x10 | type), u16(windowsUser), body);
const shareData = (type, body) => share(7, cat(u32(shareID), [0, 2], u16(body.length + 4), [type, 0], u16(0), body));

// A self-signed certificate made for these tests, whose key was not kept.
const certificate = base64('MIIBhDCCASmgAwIBAgIUHZ8wtyhHMmfUG0rLTYHE8WZchikwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMd2luZG93cy50ZXN0MB4XDTI2MTIyOTIyMDUyMFoXDTM2MTIyNjIyMDUyMFowFzEVMBMGA1UEAwwMd2luZG93cy50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC8Bs8yMKncPXgzhPWceM/lizhu4srrGCCBBGhB3yGtlHZUB3ecJTYWxbWYaT9/RS1/m2caNIh5n0yoNFVU/VfaNTMFEwHQYDVR0OBBYEFPll/bxt3R+XW81bUZwMuGY+k2UkMB8GA1UdIwQYMBaAFPll/bxt3R+XW81bUZwMuGY+k2UkMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhANyiacf/YynuNt3G8wlr6kU/PN3Dt8Wa3wf4leE9G3hbAiEA/JegJJ/+YXVChwRs+bUXZiR3EiKu8ksXFUxaQcHzLXI=');
// What a Windows server can do (Demand Active, without its share header): the
// sample of IronRDP's own test suite, SERVER_DEMAND_ACTIVE_BUFFER, 1280 by 1024.
const demandActive = base64('BABZAVJEUAANAAAACQAIAOoD3OIBABgAAQADAAACAAAAAB0EAAAAAAAAAQEUAAwAAgAAAEAGAAAWACgAAAAAAHD2E/MBAAAAAQAAABgAAACc9hPzYaaCgAAAAAAAUJG/DgAIAAABAAACABwAGAABAAEAAQAABQAEAAABAAEAAAABAAAAAwBYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAUAAAAAQAAACIAAQEBAQEAAAEBAQEBAAAAAQEBAQEBAQEAAQEBAQAAAAAAAAAAAAAAAEBCDwAAAAAAAAAAAAoACAAGAAAAEgAIAAEAAAAIAAoAAQAZABkADQBYADUAAAChBgAAAAAAAAz2E/OTWjfzAJAw4TQcOPNA9hPzBAAAAExU3OIIUNziAQAAAAhQ3OIAAAAAOPYT8y4FOPMIUNziLPYT8wAAAAAIAAoAAQAAABcACAAAAAAAGAALAAAAAAAAAAAAAAAA');

export class FakeWindows {
  // write(bytes): one message to the browser. What it answers comes to read().
  constructor(write) {
    this.write = write;
    this.channels = {}; this.parts = {}; this.opened = new Map(); this.answers = 0; this.inputs = 0; this.waiters = []; this.rest = new Uint8Array(0);
    // What the person did, in order, and what came on the dynamic channels.
    this.acts = []; this.data = []; this.asked = null;
  }
  read(data) {
    if (!this.greeted) { this.greeted = true; this.answerRDCleanPath(); return; }
    // The browser's RDP is a stream: a message may end inside a unit.
    let rest = cat(this.rest, data);
    for (;;) {
      const slow = rest[0] === 3, n = slow ? rest[2] << 8 | rest[3] : rest[1] & 0x80 ? (rest[1] & 0x7f) << 8 | rest[2] : rest[1];
      if (rest.length < 3 || rest.length < n || slow && rest.length < 4) break;
      if (!(n > 2)) throw new Error('the browser sent no RDP');
      // Fast-path input: the person's keys and pointer, counted for the tests.
      if (slow) this.pdu(rest.subarray(7, n)); else { this.inputs++; this.input(rest.subarray(0, n)); }
      rest = rest.subarray(n);
    }
    this.rest = rest;
    const waiting = this.waiters; this.waiters = [];
    for (const w of waiting) if (w.test()) { clearTimeout(w.timer); w.resolve(); } else this.waiters.push(w);
  }
  // Until the browser has said what the test asks for.
  until(test, what, ms = 20000) {
    if (test()) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`the browser did not answer: ${what}`)), ms);
      this.waiters.push({ test, resolve, timer });
    });
  }
  answerRDCleanPath() {
    const confirm = tpkt([14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 1, 0, 0, 0]);
    this.write(der(0x30, cat(der(0xa0, der(2, [0x0d, 0x3e])), der(0xa6, der(4, confirm)), der(0xa7, der(0x30, der(4, certificate))), der(0xa9, der(0x0c, ascii('windows.test'))))));
  }
  // One message of them (MS-RDPBCGR 2.2.8.1.2), as words: "down left 10,20",
  // "move 10,20", "wheel -120", "key 2e", "key up e05b", "text c".
  input(m) {
    let at = m[1] & 0x80 ? 3 : 2, count = m[0] >> 2 & 15;
    if (!count) count = m[at++];
    for (; count > 0; count--) {
      const flags = m[at] & 31, kind = m[at++] >> 5, word = i => m[at + i] | m[at + i + 1] << 8;
      if (kind === 0) { this.acts.push(`key ${flags & 1 ? 'up ' : ''}${flags & 2 ? 'e0' : ''}${m[at].toString(16).padStart(2, '0')}`); at += 1; }
      else if (kind === 1) {
        const f = word(0), place = `${word(2)},${word(4)}`, turn = f & 0x100 ? (f & 0xff) - 256 : f & 0xff;
        const button = f & 0x1000 ? 'left' : f & 0x2000 ? 'right' : 'middle';
        this.acts.push(f & 0x200 ? `wheel ${turn}` : f & 0x400 ? `wheel across ${turn}` : f & 0x7000 ? `${f & 0x8000 ? 'down' : 'up'} ${button} ${place}` : `move ${place}`);
        at += 6;
      } else if (kind === 4) { this.acts.push(`text ${flags & 1 ? 'up ' : ''}${String.fromCharCode(word(0))}`); at += 2; }
      else if (kind === 3) this.acts.push(`locks ${flags}`);
      else throw new Error(`an input of kind ${kind}`);
    }
  }
  pdu(body) {
    if (body[0] === 0x7f && body[1] === 0x65) { this.connect(body); return; }
    const kind = body[0] >> 2, channel = body[3] << 8 | body[4];
    if (kind === 10) this.write(x224(cat([0x2e, 0], be16(this.user - 1001))));
    else if (kind === 14) this.write(x224(cat([0x3e, 0], be16(this.user - 1001), be16(channel), be16(channel))));
    else if (kind === 25) {
      const long = body[6] & 0x80, data = body.subarray(long ? 8 : 7);
      if (channel === io) this.control(data); else this.staticChannel(channel, data);
    }
  }
  // The channels the browser names (CS_NET) get the numbers after the I/O one.
  connect(body) {
    const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
    // The size it asks for (CS_CORE, behind "Duca" and its length).
    for (let i = 0; i < body.length - 12 && !this.asked; i++) if (view.getUint16(i, true) === 0xc001 && view.getUint16(i + 2, true) > 100 && view.getUint32(i + 4, true) >> 16 === 8) this.asked = [view.getUint16(i + 8, true), view.getUint16(i + 10, true)];
    let at = 0;
    while (view.getUint16(at, true) !== 0xc003 || view.getUint32(at + 4, true) > 31 || view.getUint16(at + 2, true) !== 8 + 12 * view.getUint32(at + 4, true)) at++;
    const count = view.getUint32(at + 4, true), numbers = [];
    for (let i = 0; i < count; i++) {
      const name = String.fromCharCode(...body.subarray(at + 8 + 12 * i, at + 16 + 12 * i)).replace(/\0.*$/, '');
      this.channels[name] = io + 1 + i; numbers.push(io + 1 + i);
    }
    this.user = io + count + 2;
    const block = (type, b) => cat(u16(type), u16(b.length + 4), b);
    const network = cat(u16(io), u16(count), ...numbers.map(u16), count % 2 ? [0, 0] : []);
    const gcc = cat(block(0x0c01, cat(u32(0x00080010), u32(1))), block(0x0c03, network), block(0x0c02, new Uint8Array(8)));
    const answer = cat([0, 5, 0, 0x14, 0x7c, 0, 1], be16(0x8000 | gcc.length + 14), [0x14, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0], ascii('McDn'), be16(0x8000 | gcc.length), gcc);
    const parameters = [0x30, 0x1a, 2, 1, 0x22, 2, 1, 3, 2, 1, 0, 2, 1, 1, 2, 1, 0, 2, 1, 1, 2, 3, 0, 0xff, 0xf8, 2, 1, 2];
    const inner = cat([0x0a, 1, 0, 2, 1, 0], parameters, der(4, answer));
    this.write(x224(cat([0x7f, 0x66, 0x82], be16(inner.length), inner)));
  }
  control(data) {
    const type = data[2] & 0x0f;
    if (!this.informed) {
      this.informed = true;
      this.write(onChannel(io, [0x80, 0, 0, 0, 0xff, 3, 0x10, 0, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0]));
      this.write(onChannel(io, share(1, cat(u32(shareID), demandActive))));
    } else if (type === 3) {
      this.write(onChannel(io, shareData(0x1f, [1, 0, ...u16(this.user)])));
      this.write(onChannel(io, shareData(0x14, [4, 0, 0, 0, 0, 0, 0, 0])));
    } else if (type === 7 && data[14] === 0x27) {
      this.write(onChannel(io, shareData(0x14, [2, 0, ...u16(this.user), 0xea, 3, 0, 0])));
      this.write(onChannel(io, shareData(0x28, [0, 0, 0, 0, 3, 0, 4, 0])));
    }
  }
  staticChannel(number, data) {
    if (data[4] & 1) this.parts[number] = [];
    this.parts[number].push(data.slice(8));
    if (data[4] & 2 && number === this.channels.drdynvc) this.dynamicChannel(cat(...this.parts[number]));
  }
  dynamicChannel(m) {
    const kind = m[0] >> 4;
    if (kind === 5) this.ready = true;
    else if (kind === 1) this.opened.set(m[1], new DataView(m.buffer).getInt32(2, true));
    else { this.answers++; this.data.push([m[1], m.slice(2)]); }
  }
  // Lets the browser ask for another size (MS-RDPEDISP), and the sizes it has
  // asked for.
  async sizes() {
    await this.open(9, 'Microsoft::Windows::RDS::DisplayControl');
    this.send(9, cat(u32(5), u32(20), u32(1), u32(3840), u32(2400)));
  }
  get wanted() {
    return this.data.filter(([id, m]) => id === 9 && m[0] === 2).map(([, m]) => { const v = new DataView(m.buffer, m.byteOffset); return [v.getUint32(28, true), v.getUint32(32, true)]; });
  }
  sendDynamic(message) {
    const size = 15000, flags = at => (at === 0 ? 1 : 0) | (at + size >= message.length ? 2 : 0) | 0x10;
    for (let at = 0; at < message.length; at += size) this.write(onChannel(this.channels.drdynvc, cat(u32(message.length), u32(flags(at)), message.subarray(at, at + size))));
  }
  // Opens a dynamic channel, under a number below 256, and gives the browser's
  // answer: 0 for one it takes. It answers in order, so whatever was sent
  // before is behind it.
  async open(id, name) {
    if (!this.ready) { this.sendDynamic(cat([0x50, 0], u16(3), new Uint8Array(8))); await this.until(() => this.ready, 'its dynamic channels'); }
    this.opened.delete(id);
    this.sendDynamic(cat([0x10, id], ascii(name), [0]));
    await this.until(() => this.opened.has(id), `channel ${id}`);
    return this.opened.get(id);
  }
  send(id, message) {
    const part = 1590;
    if (message.length <= part) { this.sendDynamic(cat([0x30, id], message)); return; }
    this.sendDynamic(cat([0x28, id], u32(message.length), message.subarray(0, part)));
    for (let at = part; at < message.length; at += part) this.sendDynamic(cat([0x30, id], message.subarray(at, at + part)));
  }
  // Opens Windows' graphics pipeline as channel 7.
  async graphics() {
    await this.open(7, 'Microsoft::Windows::RDS::Graphics');
    this.send(7, plain(command(0x13, cat(u32(0x000a0701), u32(4), u32(2)))));
  }
  // A large pointer (MS-RDPBCGR 2.2.9.1.2.1.11) of one bit a pixel, in as many
  // fast-path pieces as it takes; said: the lengths of its masks, when they lie.
  pointer(slot, width, height, xor, and, said = [and.length, xor.length]) {
    const data = cat(u16(1), u16(slot), u16(0), u16(0), u16(width), u16(height), u32(said[0]), u32(said[1]), xor, and), size = 15000;
    for (let at = 0; at < data.length; at += size) {
      const piece = data.subarray(at, at + size), first = at === 0, last = at + size >= data.length;
      const length = piece.length + 6, fragment = first && last ? 0 : first ? 2 : last ? 1 : 3;
      this.write(cat([0, 0x80 | length >> 8, length & 0xff, 0x0c | fragment << 4], u16(piece.length), piece));
    }
  }
}

// ---- the graphics pipeline's commands (MS-RDPEGFX) ----
export const command = (kind, body) => cat(u16(kind), u16(0), u32(body.length + 8), body);
export const resetGraphics = (w, h) => command(0x0e, cat(u32(w), u32(h), u32(1), u32(0), u32(0), u32(w - 1), u32(h - 1), u32(1), new Uint8Array(300)));
export const createSurface = (id, w, h) => command(0x09, cat(u16(id), u16(w), u16(h), [0x20]));
export const mapSurface = id => command(0x0f, cat(u16(id), new Uint8Array(10)));
export const deleteContext = (id, context) => command(0x03, cat(u16(id), u32(context)));
export const startFrame = n => command(0x0b, cat(u32(0), u32(n)));
export const endFrame = n => command(0x0c, u32(n));
// A picture in the Progressive codec: every tile of a surface, all of them grey.
export function progressive(id, w, h) {
  const block = (type, body) => cat(u16(type), u32(body.length + 6), body), tiles = [];
  for (let y = 0; y < Math.ceil(h / 64); y++) for (let x = 0; x < Math.ceil(w / 64); x++) tiles.push(block(0xccc5, cat([0, 0, 0], u16(x), u16(y), [0], u16(1), u16(1), u16(1), u16(0), [0, 0, 0])));
  const region = cat([0x40], u16(1), [1, 0, 0], u16(tiles.length), u32(0), u16(0), u16(0), u16(w), u16(h), [0x66, 0x66, 0x66, 0x66, 0x66], ...tiles);
  const data = cat(block(0xccc0, cat(u32(0xcaccacca), u16(0x100))), block(0xccc3, [0, 64, 0, 0]), block(0xccc1, cat(u32(0), u16(1))), block(0xccc4, region), block(0xccc2, []));
  return command(0x02, cat(u16(id), u16(9), u32(1), [0x20], u32(data.length), data));
}
// A picture in H.264 (AVC420) for a whole surface: the parameters and the head
// of a slice, enough for the page, and nothing a decoder could draw.
export function video(id, w, h) {
  const data = cat(u32(1), u16(0), u16(0), u16(w), u16(h), [22, 100], [0, 0, 0, 1, 0x67, 0x64, 0, 0x28, 0, 0, 0, 1, 0x68, 0xee, 0, 0, 0, 1, 0x65, 0x88]);
  return command(0x01, cat(u16(id), u16(0x0b), [0x20], u16(0), u16(0), u16(w), u16(h), u32(data.length), data));
}

// ---- how the pipeline's messages are packed (ZGFX, MS-RDPEGFX 3.1.9.1) ----
export const plain = message => cat([0xe0, 0x04], message);
// `pattern` over and over up to `total` bytes, in a few bytes: the pattern
// itself, then one match that repeats it. `segments` of that in one message.
export function repeated(pattern, total, segments = 1) {
  const bits = [], put = (value, n) => { for (let i = n - 1; i >= 0; i--) bits.push(Math.floor(value / 2 ** i) & 1); };
  for (const byte of pattern) { put(0, 1); put(byte, 8); }
  if (pattern.length < 32) { put(0b10001, 5); put(pattern.length, 5); } else { put(0b10010, 5); put(pattern.length - 32, 7); }
  for (let left = total - pattern.length; left > 0;) {
    const width = Math.floor(Math.log2(left)), base = 2 ** width, more = left - base;
    if (left < 4) throw new Error('choose another total');
    put(2 ** (width - 1) - 1, width - 1); put(0, 1); put(more, width); left = 0;
  }
  const unused = (8 - bits.length % 8) % 8, bytes = [];
  for (let i = 0; i < unused; i++) bits.push(0);
  for (let i = 0; i < bits.length; i += 8) bytes.push(bits.slice(i, i + 8).reduce((n, b) => n * 2 + b, 0));
  const segment = Uint8Array.from([0x24, ...bytes, unused]);
  if (segments === 1) return cat([0xe0], segment);
  return cat([0xe1], u16(segments), u32(total * segments), ...Array(segments).fill(cat(u32(segment.length), segment)));
}
