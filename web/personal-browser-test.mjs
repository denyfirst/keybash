import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { withKey } from './page-key-check.mjs';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
// Personal mode (ADR 0021): the one question after setup, Just me's short
// menu, and the moves either way on Installation.
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
const page = await context.newPage(); const errors = [], external = [];
page.on('pageerror', error => errors.push(error.name));
context.on('request', request => { const url = request.url(); if (/^(https?|wss?):/.test(url) && !url.startsWith(config.Origin + '/')) external.push(url); });
function otp(seed, counter) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function settled() { await page.waitForFunction(() => !document.getElementById('logout')?.disabled); }
async function session() { return (await page.request.get(config.Origin + '/api/session', { headers: await withKey(page) })).json(); }
async function api(path, data, method = 'POST') {
  const state = await session();
  return page.request.fetch(config.Origin + path, { method, headers: await withKey(page, { Origin: config.Origin, 'X-Keybash-CSRF': state.csrf, 'Content-Type': 'application/json' }), data: JSON.stringify(data) });
}
// The menu's pages, as shown.
const menu = () => page.locator('.rail-item:visible').evaluateAll(items => items.map(item => item.dataset.page));
async function open(name) { await page.locator(`.rail-item[data-page=${name}]`).click(); await page.waitForURL(new RegExp(`/${name === 'access' ? '' : name}$`)); await settled(); }
let stage = 'setup';
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); const seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(seed, Math.floor(Date.now() / 30000))); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click();

  stage = 'the question';
  // It comes alone, like the phone's setup: no menu, nothing picked, and
  // Continue waits for an answer.
  await page.locator('#choose').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'Who will use this Keybash?');
  assert(!(await page.locator('.rail').isVisible()) && !(await page.locator('.topbar').isVisible()) && await page.locator('#focus-logout').isVisible(), 'the question showed beside the menu');
  assert(!(await page.locator('#vault').isVisible()), 'the workspace showed beside the question');
  assert.deepEqual(await page.locator('#choose .choose-option strong').allTextContents(), ['Just me', 'A team']);
  assert.equal(await page.locator('input[name="use-mode"]:checked').count(), 0, 'an answer was picked for them');
  assert.equal(await page.locator('#choose-done').getAttribute('aria-disabled'), 'true', 'Continue worked with no answer');
  // Until then the button asks for the choice, and does not look like one to press.
  const face = () => page.locator('#choose-done').evaluate(el => [el.textContent, getComputedStyle(el).borderTopStyle, getComputedStyle(el).backgroundColor]);
  const resting = await face(); assert.deepEqual(resting.slice(0, 2), ['Choose one to continue', 'dashed']);
  assert.equal((await session()).mode, 'ask');
  // A page's own address does not skip it.
  await page.goto(config.Origin + '/servers'); await page.locator('#choose').waitFor({ state: 'visible' }); await settled();
  assert(!(await page.locator('#servers-panel').isVisible()), 'an address skipped the question');
  // Both cards fit side by side, and one above the other on a phone.
  const across = await page.locator('.choose-option').evaluateAll(cards => cards.map(card => card.getBoundingClientRect().top));
  assert.equal(across[0], across[1], 'the two answers are not side by side');
  await page.setViewportSize({ width: 390, height: 844 });
  const down = await page.locator('.choose-option').evaluateAll(cards => cards.map(card => card.getBoundingClientRect().top));
  assert(down[1] > down[0], 'the two answers do not stack on a phone');
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the question scrolled sideways at 390px');
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.locator('.choose-option', { hasText: 'Just me' }).click();
  assert.equal(await page.locator('#choose-done').getAttribute('aria-disabled'), 'false', 'Continue stayed off after an answer');
  await page.waitForFunction(was => getComputedStyle(document.getElementById('choose-done')).backgroundColor !== was, resting[2]);
  assert.deepEqual((await face()).slice(0, 2), ['Continue', 'solid']);
  await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();

  stage = 'just me';
  // The menu leaves out People, Requests and Sessions, and their addresses
  // land on Your servers.
  assert.deepEqual(await menu(), ['access', 'files', 'servers', 'accounts', 'activity', 'backups', 'alerts', 'installation', 'account']);
  assert.equal((await session()).mode, 'personal');
  for (const path of ['/users', '/requests', '/sessions']) {
    await page.goto(config.Origin + path); await page.locator('#access-panel').waitFor({ state: 'visible' }); await settled();
    assert(!(await page.locator('#users-panel, #requests-panel, #sessions-panel').first().isVisible()), `${path} showed in Personal mode`);
  }
  // A new account is its administrator's: a line in place of the list.
  await page.goto(`${config.Origin}/servers/${config.Server}`); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#account-just-me').isVisible() && !(await page.locator('#account-people').isVisible()), 'the sheet listed people in Personal mode');
  assert.equal(await page.locator('#account-just-me').textContent(), 'You sign in with it.');
  await page.locator('#account-user').fill('deploy'); await page.locator('#account-submit').click();
  await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  const reach = await (await page.request.get(config.Origin + '/api/access', { headers: await withKey(page) })).json();
  assert.equal(reach.length, 1, 'the new account did not put its administrator on it');
  // Its page has no rule to make: nobody else to approve.
  await open('accounts'); await page.locator('#accounts-panel a', { hasText: 'deploy' }).first().click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#account-who .rule-strip').count(), 0, 'an approval rule was offered in Personal mode');
  // Activity says what was chosen.
  await open('activity'); await page.locator('#activity-panel').filter({ hasText: 'alice chose who uses Keybash: just me' }).waitFor();

  stage = 'use with a team';
  await open('installation'); await page.locator('#mode-pill').filter({ hasText: 'Just me' }).waitFor();
  assert.equal(await page.locator('#mode-move').textContent(), 'Use with a team'); assert(!(await page.locator('#mode-others').isVisible()));
  await page.locator('#mode-move').click(); await page.locator('#mode-pill').filter({ hasText: 'A team' }).waitFor(); await settled();
  assert.deepEqual(await menu(), ['access', 'files', 'servers', 'accounts', 'users', 'requests', 'sessions', 'activity', 'backups', 'alerts', 'installation', 'account']);
  assert.equal(await page.locator('#mode-move').textContent(), 'Back to just me'); assert.equal(await page.locator('#mode-move').getAttribute('aria-disabled'), 'false');
  assert.deepEqual(await page.evaluate(() => { const b = document.getElementById('mode-move').getBoundingClientRect(), h = document.getElementById('mode-hint').getBoundingClientRect(); return [h.height > 0, h.top - b.bottom >= 8]; }), [true, true], 'the words under the button touch it');
  // An invite waiting holds the way back: the button is off, and a card says
  // how many remain and where to delete them.
  await open('users'); await page.locator('#invite-person').click(); await page.locator('#invite-dialog').waitFor({ state: 'visible' });
  await page.locator('#invite-name').fill('invitee'); await page.locator('#invite-form button[type=submit]').click();
  await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  await page.locator('#close-code').click(); await page.locator('#code-dialog').waitFor({ state: 'hidden' });
  await open('installation'); await page.locator('#mode-others').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#mode-others-count').textContent(), '1 other person still has an account here.');
  assert.match(await page.locator('#mode-others').textContent(), /Delete them on People first: then you can go back to just me\./);
  assert.equal(await page.locator('#mode-move').getAttribute('aria-disabled'), 'true', 'the way back was offered while an invite waits');
  assert.equal((await api('/api/mode/change', { mode: 'personal' })).status(), 409, 'the server allowed the way back while an invite waits');
  await page.locator('#mode-others a', { hasText: 'Open People' }).click(); await page.locator('#users-panel').waitFor({ state: 'visible' }); await settled();
  const invitee = (await (await page.request.get(config.Origin + '/api/users', { headers: await withKey(page) })).json()).accounts.find(person => person.username === 'invitee');
  assert.equal((await api(`/api/users/${invitee.id}`, {}, 'DELETE')).status(), 204);

  stage = 'back to just me';
  await open('installation'); await page.locator('#mode-move').filter({ hasText: 'Back to just me' }).waitFor(); await settled();
  assert(!(await page.locator('#mode-others').isVisible()) && await page.locator('#mode-move').getAttribute('aria-disabled') === 'false', 'the way back stayed closed with nobody else here');
  await page.locator('#mode-move').click(); await page.locator('#mode-pill').filter({ hasText: 'Just me' }).waitFor(); await settled();
  assert.deepEqual(await menu(), ['access', 'files', 'servers', 'accounts', 'activity', 'backups', 'alerts', 'installation', 'account']);

  stage = 'clean';
  assert.deepEqual(errors, [], 'the page threw'); assert.deepEqual(external, [], 'the page asked another origin');
  console.log('personal mode browser checks passed');
} catch (error) {
  console.error(`personal mode browser checks failed at ${stage}: ${error.message}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
