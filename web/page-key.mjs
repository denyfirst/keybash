// The page's own key, sent beside the session cookie (ADR 0032). A browser
// sends a host's cookies to every port of it, so another program people open
// at the same name or address receives the session cookie too. What a page
// keeps in localStorage stays with its exact address, port included, so this
// key reaches Keybash alone, and Keybash answers only to both. The browser
// makes the key once, at the first request. It says nothing about the person
// and stays after they sign out.
const place = 'keybash-page-key';
// 32 bytes in base64url: 43 characters, the last with two bits to spare.
const written = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const kept = () => { const key = localStorage.getItem(place); return written.test(key ?? '') ? key : ''; };
const made = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replace('=', '');

// Read at every request, never remembered, so that tabs that each made one
// at the same moment all send the one that stayed.
export function pageKey() {
  let key = '';
  try {
    key = kept();
    if (!key) { localStorage.setItem(place, made()); key = kept(); }
  } catch { /* this browser keeps no site data here */ }
  if (!key) throw Object.assign(new Error('no page key'), { status: 'no-storage' });
  return key;
}
export const pageKeyMissing = 'This browser keeps no site data for this address, so it could not stay signed in. Allow cookies and site data for it, then reload the page.';
