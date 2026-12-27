import test from 'node:test';
import assert from 'node:assert/strict';
import { comeBack, sortGiven } from './certificate.mjs';

const pem = (name, body = 'AAAA') => `-----BEGIN ${name}-----\n${body}\n-----END ${name}-----`;
const bytes = text => new TextEncoder().encode(text);
const whys = parts => sortGiven(parts).why;

test('certificates and the key are found in any order, in any number of files', () => {
  const one = pem('CERTIFICATE', 'AAA1'), two = pem('CERTIFICATE', 'AAA2'), key = pem('PRIVATE KEY', 'AAA3');
  const want = { certificates: `${one}\n${two}\n`, key: `${key}\n`, why: '' };
  assert.deepEqual(sortGiven([`${one}\n${two}\n`, key]), want);
  assert.deepEqual(sortGiven([bytes(`Bag Attributes\n${key}\nsubject=\n${one}`), bytes(two)]), want);
  assert.deepEqual(sortGiven([one, two, key, one, key].map(text => text.replaceAll('\n', '\r\n')).map(bytes)), want, 'one given twice, with the lines of Windows');
  assert.deepEqual(sortGiven([one, two, '  \n', '']), { ...want, key: '' });
  // An older locked key says so in lines of its own.
  const locked = pem('RSA PRIVATE KEY', 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA');
  assert.equal(sortGiven([one, locked]).key, `${locked}\n`);
  for (const name of ['RSA PRIVATE KEY', 'EC PRIVATE KEY', 'ENCRYPTED PRIVATE KEY']) assert.equal(sortGiven([`${pem('EC PARAMETERS')}\n${pem(name)}`]).key, `${pem(name)}\n`);
});

test('a certificate as bytes and a text of PowerShell are read; other kinds are named', () => {
  const der = Uint8Array.from([0x30, 0x82, 0x01, 0x00, 0x30, ...Array(251).fill(7)]);
  const { certificates, why } = sortGiven([der]);
  assert.equal(why, '');
  const lines = certificates.trimEnd().split('\n');
  assert.deepEqual([lines[0], lines.at(-1)], ['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----']);
  assert(lines.slice(1, -1).every(line => line.length <= 64 && line));
  assert.deepEqual(Uint8Array.from(atob(lines.slice(1, -1).join('')), c => c.charCodeAt(0)), der);
  const text = pem('CERTIFICATE'), wide = new Uint8Array(2 + text.length * 2); wide.set([0xff, 0xfe]);
  [...text].forEach((c, i) => { wide[2 + 2 * i] = c.charCodeAt(0); });
  assert.equal(sortGiven([wide]).certificates, `${text}\n`);
  // A .p7b begins with its name, a .pfx and a key as bytes with a number.
  assert.equal(whys([Uint8Array.from([0x30, 0x82, 0x01, 0x00, 0x06, 0x09])]), 'kind');
  assert.equal(whys([Uint8Array.from([0x30, 0x05, 0x02, 0x01, 0x03])]), 'kind');
  assert.equal(whys([pem('PKCS7')]), 'kind');
});

test('what cannot be used is refused whole', () => {
  assert.equal(whys(['hello']), 'nothing');
  assert.equal(whys([pem('CERTIFICATE'), 'hello']), 'nothing');
  assert.equal(whys([]), 'nothing'); assert.equal(whys(['', ' ']), 'nothing');
  assert.equal(whys([pem('PRIVATE KEY', 'AAA1'), pem('PRIVATE KEY', 'AAA2')]), 'keys');
  assert.equal(whys([pem('CERTIFICATE', 'A'.repeat(61 * 1024))]), 'large');
  assert.deepEqual(sortGiven([pem('PRIVATE KEY', 'AAA1'), 'hello']), { certificates: '', key: '', why: 'nothing' });
});

// A Keybash that answers in turn, each answer a status, 0 for a connection the
// browser did not open; the clock moves with the waits.
function keybash(...answers) {
  let at = 0; const waits = [];
  const keep = async () => { const status = answers.length > 1 ? answers.shift() : answers[0]; if (status !== 200) throw Object.assign(new Error('refused'), status ? { status } : {}); };
  return { waits, back: comeBack(keep, 60, { now: () => at, wait: async ms => { waits.push(ms); at += ms; } }) };
}
test('the browser comes back until Keybash says how it went', async () => {
  const quick = keybash(409, 409, 200);
  assert.equal(await quick.back, 'kept'); assert.deepEqual(quick.waits, [150, 150]);
  const refused = keybash(...Array(55).fill(0), 410);
  assert.equal(await refused.back, 'undone'); assert.deepEqual(new Set(refused.waits), new Set([1000]));
  assert.equal(await keybash(503, 200).back, 'kept');
  const lost = keybash(0);
  assert.equal(await lost.back, 'lost'); assert(lost.waits.length > 85 && lost.waits.length < 95);
  await assert.rejects(keybash(0, 401).back, { status: 401 });
  await assert.rejects(keybash(403).back, { status: 403 });
});
