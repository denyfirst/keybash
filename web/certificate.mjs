// What an administrator gives for Keybash's own certificate (ADR 0037, part
// 2), sorted on this device before any of it is sent, and the minute in which
// this browser has to take the new one.

const most = 60 * 1024;
const text64 = bytes => { let text = ''; for (const byte of bytes) text += String.fromCharCode(byte); return btoa(text).replace(/.{64}(?=.)/g, '$&\n'); };

// words is the PEM text of one file, or null for a file of another kind. A
// certificate alone may come as its bytes (DER, a .cer of Windows); a .p7b, a
// .pfx and a private key as bytes begin otherwise.
function words(bytes) {
  if (bytes[0] === 0x30) {
    const inside = 2 + (bytes[1] & 0x80 ? bytes[1] & 0x7f : 0);
    return bytes[inside] === 0x30 ? `-----BEGIN CERTIFICATE-----\n${text64(bytes)}\n-----END CERTIFICATE-----\n` : null;
  }
  // PowerShell writes text in UTF-16 unless told otherwise.
  return new TextDecoder(bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : 'utf-8').decode(bytes);
}

// sortGiven sorts texts and files, in any order and any number to a file, into
// the certificates and the one private key among them. why says what cannot be
// used: 'large', 'kind' (a .p7b, a .pfx or another that is not PEM text),
// 'nothing', or 'keys' for two private keys.
export function sortGiven(parts) {
  const out = { certificates: '', key: '', why: '' };
  const refused = why => ({ certificates: '', key: '', why });
  if (parts.reduce((size, part) => size + part.length, 0) > most) return refused('large');
  const certificates = new Set(), keys = new Set();
  for (const part of parts) {
    const text = typeof part === 'string' ? part : words(part);
    if (text === null) return refused('kind');
    let found = 0;
    for (const [block, name] of text.matchAll(/-----BEGIN ([A-Z0-9 ]{1,40})-----[\s\S]*?-----END \1-----/g)) {
      found++;
      if (name === 'CERTIFICATE') certificates.add(block.replace(/\r\n?/g, '\n'));
      else if (name === 'PRIVATE KEY' || name.endsWith(' PRIVATE KEY')) keys.add(block.replace(/\r\n?/g, '\n'));
      else if (name === 'PKCS7' || name === 'CMS') return refused('kind');
    }
    if (!found && text.trim()) return refused('nothing');
  }
  if (keys.size > 1) return refused('keys');
  if (!certificates.size && !keys.size) return refused('nothing');
  out.certificates = [...certificates].map(block => block + '\n').join('');
  for (const block of keys) out.key = block + '\n';
  return out;
}

// comeBack asks Keybash to keep the new certificate until it says how that
// went. A connection from before it is closed and proves nothing (409), so the
// next one follows at once; a browser that does not take the certificate opens
// none, and after seconds Keybash is back with the one from before and says
// that it is over (410). 'lost' is a Keybash that has not answered long after.
export async function comeBack(keep, seconds, { now, wait }) {
  const end = now() + seconds * 1000;
  for (;;) {
    let pause = 1000;
    try { await keep(); return 'kept'; }
    catch (error) {
      if (error?.status === 410) return 'undone';
      if (error?.status === 409) pause = 150;
      // It could not be written just now: there is still time.
      else if (error?.status !== undefined && error.status !== 503) throw error;
    }
    if (now() > end + 30000) return 'lost';
    await wait(pause);
  }
}
