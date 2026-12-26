import { chromium, request as requests } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keepsOnlyItsKey, keyOf } from './page-key-check.mjs';
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, new URL(config.Neighbour).hostname);
assert.notEqual(config.Origin, config.Neighbour);
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const errors = []; let stage = '';
async function open(setup = async () => {}) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  await setup(context);
  const page = await context.newPage(), asked = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('request', request => { if (request.url().startsWith(config.Origin + '/api/')) asked.push(`${request.method()} ${new URL(request.url()).pathname}`); });
  return { context, page, asked };
}
const settled = page => page.waitForFunction(() => !document.getElementById('logout')?.disabled && !document.body.hasAttribute('data-busy'));
async function signIn(page, code) {
  await page.locator('#username').fill(config.Username); await page.locator('#password').fill(config.Password); await page.locator('#signin button[type=submit]').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#challenge').waitFor({ state: 'visible' }); await settled(page);
  await page.locator('#challenge .code-switch').click(); await page.locator('#factor-code').fill(code); await page.locator('#factor button[type=submit]').click();
  await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);
}
try {
  stage = 'a browser that keeps no site data';
  {
    const { context, page, asked } = await open(context => context.addInitScript(() => Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('denied', 'SecurityError'); } })));
    await page.goto(config.Origin + '/login');
    await page.locator('#notice').filter({ hasText: /^This browser keeps no site data for this address, so it could not stay signed in\. Allow cookies and site data for it, then reload the page\.$/ }).waitFor();
    for (const form of ['signin', 'bootstrap', 'claim', 'recover']) assert(!(await page.locator('#' + form).isVisible()), 'a password is asked for that could not sign in: ' + form);
    assert.deepEqual(asked, []);
    await context.close();
  }

  stage = 'signing in';
  const { context, page, asked } = await open();
  await page.goto(config.Origin + '/login'); await page.locator('#signin').waitFor({ state: 'visible' });
  await signIn(page, config.Codes[0]); await keepsOnlyItsKey(page);
  const key = await keyOf(page);

  stage = 'use is said by the page';
  assert(asked.includes('POST /api/session/use'), 'opening the workspace was not said');
  asked.length = 0; await page.locator('.rail-item[data-page=account]').click(); await page.waitForURL(config.Origin + '/account'); await settled(page);
  assert.equal(asked.filter(one => one === 'POST /api/session/use').length, 1, 'opening a page was not said once');

  stage = 'a neighbour on another port';
  // Another program at the same address, opened in the same browser.
  const other = await context.newPage(); await other.goto(config.Neighbour + '/');
  const { cookies } = await other.evaluate(() => fetch('/seen').then(answer => answer.json()));
  const session = cookies.find(cookie => cookie.startsWith('__Host-keybash-session='));
  // The premise: the browser hands it the session. Without this the rest
  // below would prove nothing.
  assert.equal(session, '__Host-keybash-session=' + (await context.cookies()).find(cookie => cookie.name === '__Host-keybash-session').value, 'the browser kept the cookie from the neighbour');
  assert.deepEqual(await other.evaluate(() => [...Object.keys(localStorage), ...Object.keys(sessionStorage)]), [], 'the neighbour reads the page’s key');
  // It cannot have the person's own browser ask for it either.
  assert.equal(await other.evaluate(origin => fetch(origin + '/api/session', { credentials: 'include', headers: { 'X-Keybash-Page-Key': 'A'.repeat(43) } }).then(() => 'answered', () => 'refused'), config.Origin), 'refused');
  assert.equal(await other.evaluate(origin => fetch(origin + '/api/session', { credentials: 'include' }).then(() => 'answered', () => 'refused'), config.Origin), 'refused');
  // And from its own side, with every cookie it was sent, it is signed out.
  const thief = await requests.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: { Cookie: cookies.join('; '), Origin: config.Origin, 'X-Keybash-Request': '1' } });
  for (const headers of [{}, { 'X-Keybash-Page-Key': 'A'.repeat(43) }, { 'X-Keybash-Page-Key': key.slice(1) }]) {
    for (const [method, path, data] of [['GET', '/api/session'], ['GET', '/api/users'], ['GET', '/api/servers'], ['POST', '/api/session/use', {}], ['POST', '/api/reauth', { code: config.Codes[1] }], ['POST', '/api/mfa/enrollment', {}], ['DELETE', '/api/session', {}]]) {
      const answer = await thief.fetch(config.Origin + path, { method, headers, data });
      assert.equal(answer.status(), 401, `${method} ${path} with the cookie alone`);
      assert.equal(await answer.text(), await (await requests.newContext({ ignoreHTTPSErrors: true })).fetch(config.Origin + '/api/session', { headers: { 'X-Keybash-Request': '1' } }).then(one => one.text()), 'the refusal says more than signed out');
    }
  }
  await thief.dispose(); await other.close();
  // The person noticed nothing, and the code tried with the cookie is unused.
  await page.reload(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);
  assert.equal(await page.evaluate(async ([key, code]) => { const headers = { 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': key }, { csrf } = await (await fetch('/api/session', { headers })).json(); return (await fetch('/api/reauth', { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json', 'X-Keybash-CSRF': csrf }, body: JSON.stringify({ code }) })).status; }, [key, config.Codes[1]]), 204, 'the code was used up');

  stage = 'a second tab';
  const second = await context.newPage(); await second.goto(config.Origin + '/'); await second.locator('#vault').waitFor({ state: 'visible' }); await settled(second);
  assert.equal(await keyOf(second), key); await second.close();

  stage = 'the key is gone, the cookie is not';
  await page.evaluate(() => localStorage.clear());
  const pages = []; page.on('framenavigated', frame => { if (frame === page.mainFrame()) pages.push(new URL(frame.url()).pathname); });
  await page.reload(); await page.waitForURL(config.Origin + '/login'); await page.locator('#signin').waitFor({ state: 'visible' });
  await page.waitForTimeout(1000);
  assert.deepEqual(pages, ['/account', '/login'], 'the pages go round in a circle');
  await signIn(page, config.Codes[2]); await keepsOnlyItsKey(page); assert.notEqual(await keyOf(page), key);

  stage = 'signed out';
  const mine = await keyOf(page);
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); await page.locator('#signin').waitFor({ state: 'visible' });
  assert.equal(await keyOf(page), mine, 'signing out took the browser’s key');
  assert.deepEqual(errors, []);
  console.log('Page key: no storage, sign-in, use, a neighbour on another port with the cookie alone, a second tab, a cleared key and sign-out passed');
} catch (error) { console.log(stage + ':', error.code === 'ERR_ASSERTION' ? error.message : error.name, 'at line', (error.stack ?? '').match(/page-key-browser-test\.mjs:(\d+)/)?.[1] ?? '?'); throw new Error('browser page key checks failed'); }
finally { await browser.close(); }
