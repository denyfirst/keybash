// What the browser tests need of the page's own key (ADR 0032).
import assert from 'node:assert/strict';

const place = 'keybash-page-key';
// The key this page's requests carry, for a request the test makes itself.
export const keyOf = page => page.evaluate(place => localStorage.getItem(place) ?? '', place);
export const withKey = async (page, headers = {}) => ({ 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': await keyOf(page), ...headers });
// A browser that is signed in already: the session's cookie and the page key
// it was signed in with, from the test's own fixture.
export async function signedIn(context, config) {
  await context.addCookies([{ name: config.Cookie, value: config.Value, url: config.Origin }]);
  await context.addInitScript(([origin, place, key]) => { if (location.origin === origin) localStorage.setItem(place, key); }, [config.Origin, place, config.PageKey]);
}
// A page keeps nothing in the browser but that key, whatever else is named.
export async function keepsOnlyItsKey(page, say, ...also) {
  const kept = await page.evaluate(() => [...Object.keys(localStorage), ...Object.keys(sessionStorage).map(name => 'session ' + name)].sort());
  assert.deepEqual(kept, [place, ...also].sort(), say ?? 'the page keeps something of its own in the browser');
  const key = await keyOf(page); assert.match(key, /^[A-Za-z0-9_-]{43}$/);
  // Cookies and addresses reach other programs on the host, the key may not.
  for (const cookie of await page.context().cookies()) assert(!decodeURIComponent(cookie.value).includes(key), 'a cookie carries the page key: ' + cookie.name);
  assert(!page.url().includes(key), 'the address carries the page key');
}
