import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { keepsOnlyItsKey, withKey } from './page-key-check.mjs';
import { readFileSync, statSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { checkBackdrop } from './backdrop-check.mjs';
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1100 } });
const page = await context.newPage(); const errors = [], external = [], secretURLs = [];
const inviteePassword = 'Synthetic invitee password 2026!', inviteeNewPassword = 'Synthetic invitee new password 2026!'; let seed = '', codes = [], seconds = config.Unix, invite = '', inviteSeed = '', resetCode = '', resetSeed = '', passwordCode = '';
page.on('pageerror', error => errors.push(error.name));
page.on('request', request => {
  if (!request.url().startsWith(config.Origin + '/')) external.push('external request');
  if ([config.Password, config.Code, seed, invite, inviteSeed, inviteePassword, inviteeNewPassword, resetCode, resetSeed, passwordCode, ...codes].filter(Boolean).some(secret => request.url().includes(secret) || request.url().includes(encodeURIComponent(secret)))) secretURLs.push('secret URL');
});
function otp(counter = Math.floor(seconds / 30), key32 = seed) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of key32) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(input).digest(); const offset = digest[19] & 15;
  return ((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function fixture(action) { const response = await page.request.post(config.Origin + '/__fixture/' + action, { headers: { 'X-Fixture-Control': config.Control } }); assert.equal(response.status(), 200); seconds = (await response.json()).Unix; }
async function settled() { await page.waitForFunction(() => !document.body.hasAttribute('data-busy')); }
async function session() { return (await page.request.get(config.Origin + '/api/session', { headers: await withKey(page) })).json(); }
async function api(path, data, method = 'POST') { const state = await session(); return page.request.fetch(config.Origin + path, { method, headers: await withKey(page, { Origin: config.Origin, 'X-Keybash-CSRF': state.csrf, 'Content-Type': 'application/json' }), data }); }
async function login() { await page.locator('#username').fill(config.Username); await page.locator('#password').fill(config.Password); await page.locator('#signin button[type=submit]').click(); await page.waitForURL(config.Origin + '/'); await settled(); }
async function lapse() { for (let i = 0; i < 10; i++) await fixture('tick'); } // past the ten-minute fresh window
// The code goes by itself as its sixth digit arrives; the field takes it with no click first.
async function stepUp(code) { await page.locator('#stepup-dialog').waitFor({ state: 'visible' }); assert.equal(await page.evaluate(() => document.activeElement.id), 'stepup-code', 'the step-up code needs a click first'); await page.keyboard.type(code); }
// The server's clock as the page sees it: the gateway's own answers, with
// their Date moved by shift seconds (null: as sent). The fixture clock that
// checks the codes is not touched, so a refusal is the gateway's own.
async function skew(shift) {
  await page.unroute(config.Origin + '/api/**');
  if (shift !== null) await page.route(config.Origin + '/api/**', async route => { const response = await route.fetch(); await route.fulfill({ response, headers: { ...response.headers(), date: new Date(Date.now() + shift * 1000).toUTCString() } }); });
}
// The page out of view for ms milliseconds, by its own clock, and back again.
const away = ms => page.evaluate(ms => {
  const real = Date.now, left = real(), show = state => { Object.defineProperty(document, 'visibilityState', { value: state, configurable: true }); document.dispatchEvent(new Event('visibilitychange')); };
  Date.now = () => left; show('hidden'); Date.now = () => left + ms; show('visible'); Date.now = real; delete document.visibilityState;
}, ms);
// What a refusal says of the clocks: '' when nothing.
const clockSays = async (id = 'notice') => (await page.locator('#' + id).textContent()).match(/The Keybash server’s clock is (.+?) this device’s\. Authentication codes follow the time, so while the clocks are this far apart, right codes can be refused\. If this device’s time is right, an administrator needs to set the Keybash server’s clock\.$/)?.[1] ?? '';
try {
  await page.goto(config.Origin + '/'); await page.waitForURL(config.Origin + '/login');
  await page.locator('#bootstrap').waitFor({ state: 'visible' }); await checkBackdrop(page, 'print', 'the sign-in page');
  await page.locator('#setup-code').fill(' ' + config.Code + '  '); await page.locator('#setup-user').fill(config.Username); await page.locator('#setup-password').fill(config.Password);
  // A look at another tab leaves what is typed; five minutes away empty it.
  await away(299000); assert.equal(await page.locator('#setup-password').inputValue(), config.Password, 'a look at another tab emptied a password'); assert.notEqual(await page.locator('#setup-code').inputValue(), '', 'a look at another tab emptied a code');
  await away(300000); assert.equal(await page.locator('#setup-password').inputValue(), '', 'a password stayed on a page left alone'); assert.equal(await page.locator('#setup-code').inputValue(), '', 'a code stayed on a page left alone');
  await page.locator('#setup-code').fill(' ' + config.Code + '  '); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#enroll').waitFor({ state: 'visible' }); await settled();
  // Until the second factor is done the page is its card alone: no menu, and Sign out under the card.
  const alone = async () => { assert(!(await page.locator('.rail').isVisible()) && !(await page.locator('.topbar').isVisible()), 'the menu shows before the second factor'); assert(await page.locator('#focus-logout').isVisible(), 'no Sign out under the card'); assert.equal(await page.locator('#focus-account').textContent(), await page.locator('#account').textContent()); };
  await alone(); await checkBackdrop(page, 'print', 'the authenticator setup');
  assert.equal((await page.request.get(config.Origin + '/api/access', { headers: await withKey(page) })).status(), 403, 'a password-only session listed servers');
  // Interrupted here, whoever installed this copy goes on with the printed code.
  await page.locator('#focus-logout').click(); await page.waitForURL(config.Origin + '/login'); await page.locator('#signin').waitFor({ state: 'visible' });
  await page.locator('#username').fill(config.Username); await page.locator('#password').fill(config.Password); await page.locator('#signin button[type=submit]').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#setup-proof').waitFor({ state: 'visible' }); await settled(); assert(await page.locator('#setup-first').isVisible(), 'the first administrator is not told which code is asked for');
  await page.locator('#enroll-setup').fill('A'.repeat(43)); await page.locator('#begin-enroll').click(); await page.locator('#notice').filter({ hasText: 'it is the bootstrap code from its terminal' }).waitFor(); await settled();
  await page.locator('#enroll-setup').fill(' ' + config.Code + ' ');
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); seed = await page.locator('#seed').textContent(); assert.match(seed, /^[A-Z2-7]{32}$/); await settled();
  // The QR code is the server's drawing of this seed, module for module, with a
  // four-module quiet margin; a repeated request shows the same seed.
  const drawn = await page.locator('#seed-qr').evaluate(svg => ({ box: svg.getAttribute('viewBox'), d: svg.querySelector('path')?.getAttribute('d') ?? '' }));
  const again = await (await api('/api/mfa/enrollment', {})).json(); assert.equal(again.secret, seed);
  const cells = new Set(); for (const m of drawn.d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) for (let i = 0; i < +m[3]; i++) cells.add(`${+m[1] + i},${m[2]}`);
  assert.equal(drawn.box, `-4 -4 ${again.qr.length + 8} ${again.qr.length + 8}`);
  again.qr.forEach((row, y) => [...row].forEach((c, x) => { if (cells.has(`${x},${y}`) !== (c === '1')) assert.fail('QR module differs from the seed'); }));
  assert.equal(cells.size, again.qr.join('').split('1').length - 1);
  assert.equal(await page.locator('#seed').evaluate(el => el.value), seed, 'grouped key copies with spaces');
  // Leaving the page takes the code and the key off the screen.
  await page.evaluate(() => { Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true }); document.dispatchEvent(new Event('visibilitychange')); delete document.visibilityState; });
  assert.equal(await page.locator('#seed-qr path').count(), 0); assert.equal(await page.locator('#seed').textContent(), ''); assert(await page.locator('#qr-start').isVisible());
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); assert.equal(await page.locator('#seed').textContent(), seed); await settled();
  // A refused code says how far the server's clock is from this device's,
  // and which way, once they differ by 30 seconds or more: here days behind.
  await skew(-2 * 86400); await page.locator('#enrollment-code').fill(otp(Math.floor(seconds / 30) + 7)); await page.locator('#enrollment button').click();
  await page.locator('#notice').filter({ hasText: 'Not accepted' }).waitFor(); await settled(); assert.equal(await clockSays(), '2 days behind'); await skew(null);
  // Typed digit by digit, the six boxes stay where they are: the first box is
  // not scrolled out of sight after the sixth digit.
  await page.locator('#enrollment-code').pressSequentially(otp(Math.floor(seconds / 30) - 1));
  assert.deepEqual(await page.locator('#enrollment .code-boxes').evaluate(box => [box.scrollLeft, box.querySelector('span').getBoundingClientRect().left >= box.getBoundingClientRect().left]), [0, true], 'the code boxes scrolled');
  await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); codes = (await page.locator('#recovery-codes').inputValue()).split('\n'); assert.equal(codes.length, 10); await settled();
  await alone(); await page.locator('#saved-recovery').click();
  // Then one question, alone on the page like the phone's setup, with no
  // answer picked: who will use this Keybash (ADR 0021). An address does not
  // skip it. This copy is for a team; Personal mode has its own driver.
  await page.locator('#choose').waitFor({ state: 'visible' }); await settled(); await alone();
  assert.equal(await page.locator('h1').textContent(), 'Who will use this Keybash?'); assert.equal(await page.locator('#choose-done').getAttribute('aria-disabled'), 'true');
  await page.goto(config.Origin + '/users'); await page.locator('#choose').waitFor({ state: 'visible' }); await settled(); assert(!(await page.locator('#users-panel').isVisible()), 'an address skipped the question');
  await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('.rail').isVisible() && !(await page.locator('#focus-logout').isVisible()), 'the ready workspace has no menu');
  assert.equal(await page.locator('#recovery-codes').inputValue(), '');
  assert.equal(await page.locator('#reauth, #reauth-password').count(), 0, 'standing re-verification form');
  // A page per path. Without servers to reach, "/" shows People to an
  // administrator, the menu marks it, and Your servers and Servers stay
  // hidden; Account is its own page.
  assert(await page.locator('#users-panel').isVisible()); assert(!(await page.locator('#account-panel').isVisible()));
  assert.equal(await page.locator('.rail-item[aria-current=page]').getAttribute('data-page'), 'users');
  assert(!(await page.locator('.rail-item[data-page=access]').isVisible())); assert(!(await page.locator('.rail-item[data-page=servers]').isVisible()));
  assert.equal(await page.locator('.rail-item[href="/keys"], #records-panel').count(), 0, 'the page still offers keys and passwords');
  assert(await page.locator('#invite-person').isVisible()); await checkBackdrop(page, 'room', 'People');
  await page.locator('.rail-item[data-page=account]').click(); await page.waitForURL(config.Origin + '/account'); await page.locator('#account-panel').waitFor({ state: 'visible' }); await settled();
  assert(!(await page.locator('#users-panel').isVisible())); assert.equal(await page.locator('h1').textContent(), 'Your account'); assert.equal(await page.title(), 'Keybash · Your account'); assert(!(await page.locator('#invite-person').isVisible()));
  // Reached by its address, this copy offers no passkey, and says why (ADR 0022).
  assert(await page.locator('#passkeys-unnamed').isVisible() && await page.locator('#passkeys-part').isHidden(), 'an address offered passkeys');
  assert.equal(await page.locator('#passkeys-unnamed .hint').textContent(), 'Passkeys need Keybash to have a name, such as keybash.lan. This copy is reached by its address.');
  assert(await page.locator('#reset-dialog .passkey-words').first().evaluate(words => getComputedStyle(words).display === 'none'), 'the reset sheet spoke of passkeys under an address');
  // The look is the account's: a chosen scheme and a collapsed menu come back
  // with the page from the server, and nothing is kept in the browser's
  // storage. The browser holds only the server's copy of the scheme. The
  // scheme is one of System, Light and Dark: System at first, and again when
  // chosen, so the sign-in page then follows the device too.
  assert.equal(await page.evaluate(() => document.documentElement.outerHTML.match(/^<html[^>]*>/)[0]), '<html lang="en">');
  const lookSaved = () => page.waitForResponse(r => r.url() === config.Origin + '/api/preferences' && r.request().method() === 'POST' && r.status() === 204);
  const schemes = () => page.evaluate(() => [document.documentElement.dataset.theme ?? 'system', ...[...document.querySelectorAll('.scheme input:checked')].map(input => input.value)]);
  const scheme = (where, value) => page.locator(`${where} .scheme-option:has(input[value="${value}"])`);
  const signInRoot = async () => { const signIn = await page.context().newPage(); await signIn.goto(config.Origin + '/login'); const root = await signIn.evaluate(() => document.documentElement.outerHTML.match(/^<html[^>]*>/)[0]); await signIn.close(); return root; };
  assert.deepEqual(await schemes(), ['system', 'system', 'system'], 'the scheme does not start at System');
  assert.deepEqual(await page.locator('.topbar').getByRole('radio').evaluateAll(radios => radios.map(radio => radio.labels[0].textContent)), ['System', 'Light', 'Dark'], 'the bar does not name the three schemes');
  let looked = lookSaved(); await scheme('.topbar', 'dark').click(); await looked;
  assert.deepEqual(await schemes(), ['dark', 'dark', 'dark'], 'Dark was not chosen in the bar and the menu');
  // The sign-in page, drawn before anyone signs in, takes the same scheme.
  assert.equal(await signInRoot(), '<html lang="en" data-theme="dark">', 'the sign-in page did not take the chosen scheme');
  // The keyboard moves along the three, as with any radio buttons, and keeps
  // its place.
  looked = lookSaved(); await page.locator('.topbar input[value="dark"]').focus(); await page.keyboard.press('ArrowLeft'); await looked;
  assert.deepEqual(await schemes(), ['light', 'light', 'light'], 'the arrow key did not choose Light');
  assert.equal(await page.evaluate(() => `${document.activeElement.name} ${document.activeElement.value}`), 'scheme-bar light', 'the arrow key lost its place');
  assert.equal(await signInRoot(), '<html lang="en" data-theme="light">', 'the sign-in page did not follow the new scheme');
  // The button that folds the menu is inside it, and the person shows by initial.
  assert.equal(await page.locator('.rail .rail-head #rail-collapse').count(), 1, 'the menu button is outside the menu'); assert.equal(await page.locator('.topbar .rail-collapse').count(), 0);
  assert.equal(await page.locator('.rail-user .avatar').textContent(), config.Username[0], 'the menu shows no initial');
  looked = lookSaved(); await page.locator('#rail-collapse').click(); await looked;
  await page.reload(); await page.locator('#account-panel').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual(await page.evaluate(() => [document.documentElement.dataset.theme, document.documentElement.dataset.menu]), ['light', 'collapsed'], 'the look did not come back with the page');
  assert.deepEqual(await schemes(), ['light', 'light', 'light'], 'the page came back without its scheme chosen');
  assert.equal(await page.locator('#rail-collapse').getAttribute('aria-expanded'), 'false');
  assert(await page.locator('.rail-item[data-page=account]').isVisible(), 'the collapsed menu lost its pages'); assert.equal(await page.locator('.rail-item[data-page=account]').textContent(), 'Your account');
  await keepsOnlyItsKey(page, 'the look was kept in the browser');
  looked = lookSaved(); await page.locator('#rail-collapse').click(); await looked;
  assert.equal(await page.evaluate(() => document.documentElement.dataset.menu ?? null), null);
  looked = lookSaved(); await scheme('.topbar', 'system').click(); await looked;
  assert.deepEqual(await schemes(), ['system', 'system', 'system'], 'System could not be chosen again');
  assert.equal(await signInRoot(), '<html lang="en">', 'the sign-in page kept a scheme after System');
  // Installation says what this copy is, and how to add a server and update it.
  await page.locator('.rail-item[data-page=installation]').click(); await page.waitForURL(config.Origin + '/installation'); await page.locator('#installation-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#install-serves').filter({ hasText: /^No servers/ }).waitFor();
  assert.equal(await page.locator('h1').textContent(), 'Installation'); assert(!(await page.locator('#account-panel').isVisible()));
  // A test build is built from source: no release name (ADR 0013).
  assert.match(await page.locator('#install-version').textContent(), /^(Built from source; no commit recorded\.|Built from source, commit [0-9a-f]{7}( · .+)?)$/);
  assert.match(await page.locator('#command-upgrade').textContent(), /sudo sh scripts\/upgrade\.sh --stage=/); assert(!(await page.locator('#command-build').textContent()).endsWith('--with-rdp'));
  // Signed releases (ADR 0013; the fixture's checker names v0.2.0, and this
  // copy runs v0.1.0). Nothing is asked until an administrator checks. Then
  // the release shows, with a mark in the menu and steps that name it and the
  // key this Keybash holds; Check now waits a minute; the daily check turns on
  // and off.
  assert.equal(await page.locator('#release-pill').textContent(), 'Not checked');
  assert(await page.locator('#rail-update').isHidden(), 'a release was told before any check');
  assert(await page.locator('#update-source').isVisible() && await page.locator('#update-release').isHidden(), 'a build from source does not update from its checkout first');
  const asking = new Set(), aboutReleases = change => asked => { if (asked.url().endsWith('/api/updates')) asking[change](asked); };
  page.on('request', aboutReleases('add')); page.on('requestfinished', aboutReleases('delete')); page.on('requestfailed', aboutReleases('delete'));
  await page.locator('#release-check').click();
  await page.locator('#release-pill').filter({ hasText: 'v0.2.0 available' }).waitFor();
  assert.equal(await page.locator('#release-state').textContent(), 'v0.2.0 is out, signed with the release key. This copy runs v0.1.0. Update below.');
  assert.equal(await page.locator('#release-check').getAttribute('aria-disabled'), 'true', 'Check now did not wait a minute'); assert.match(await page.locator('#release-check-label').textContent(), /^Check again in \d+ s$/);
  assert(await page.locator('#rail-update').isVisible(), 'no mark on Installation in the menu');
  await page.locator('#update-way .segment[data-way=release]').click();
  assert(await page.locator('#update-release-steps').isVisible() && await page.locator('#update-source').isHidden(), 'the release steps do not show');
  // The lines are docs/VERIFY.md's, which CI runs as they are written, for the
  // release found: without the RDP runtime here, and with it where there is one.
  const documented = marker => { const block = readFileSync(new URL('../docs/VERIFY.md', import.meta.url), 'utf8').split(`<!-- scripts/release-lines-test.sh runs these lines ${marker} -->\n\`\`\`sh\n`)[1].split('\n```')[0]; assert.match(block, /^V=v0\.1\.0$/m); return block.replace(/^V=v0\.1\.0$/m, 'V=v0.2.0'); };
  const releaseLines = () => page.locator('#command-release-get, #command-release-upgrade').allTextContents();
  assert.deepEqual(await releaseLines(), [documented('as they are, without RDP.'), documented('after each of the two above.')], 'the release steps are not the lines of docs/VERIFY.md');
  await page.route(config.Origin + '/api/installation', async route => { const response = await route.fetch(); await route.fulfill({ response, json: { ...await response.json(), rdp: true } }); });
  await page.locator('.rail-item[data-page=account]').click(); await page.locator('#account-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('.rail-item[data-page=installation]').click(); await page.locator('#installation-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#command-release-get').filter({ hasText: 'keybash-rdp-runtime' }).waitFor();
  assert.deepEqual(await releaseLines(), [documented('as they are, with RDP.'), documented('after each of the two above.')], 'the release steps with RDP are not the lines of docs/VERIFY.md');
  await page.unroute(config.Origin + '/api/installation');
  // Steps only to a newer release. This copy's own needs none; an older one,
  // signed too, is said to be odd and never offered; a copy that is no release
  // cannot tell, and says so beside the steps.
  const releases = await (await page.request.get(config.Origin + '/api/updates', { headers: await withKey(page) })).json();
  const shown = async (change, pill) => {
    await page.route(config.Origin + '/api/updates', route => route.fulfill({ status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, body: JSON.stringify({ ...releases, wait: 0, ...change }) }));
    await page.locator('.rail-item[data-page=account]').click(); await page.locator('#account-panel').waitFor({ state: 'visible' }); await settled();
    while (asking.size) await page.waitForTimeout(50); // the card follows Check now each second: a late answer to that would cover this one
    await page.locator('.rail-item[data-page=installation]').click(); await page.locator('#release-pill').filter({ hasText: pill }).waitFor(); await settled();
    await page.unroute(config.Origin + '/api/updates');
    const steps = await page.locator('#update-release-steps').isVisible();
    assert.equal(await page.locator('#update-release-none').isVisible(), !steps); assert.equal((await releaseLines()).every(line => line !== ''), steps, 'lines are kept for steps that do not show');
    return [await page.locator('#release-pill').getAttribute('data-state'), steps, await page.locator(steps ? '#update-release-name' : '#update-release-none').textContent(), await page.locator('#rail-update').isVisible()];
  };
  assert.deepEqual(await shown({ running: 'v0.2.0', latest: 'v0.1.0', newer: false }, 'Do not go back'), ['danger', false, 'There is no newer release to update to.', false]);
  assert.equal(await page.locator('#release-state').textContent(), 'This copy runs v0.2.0, but the latest release GitHub names is v0.1.0, which is older. A newer one was taken down, or somebody changed what is latest. An older release brings back every fault mended since.');
  assert.deepEqual(await shown({ running: 'v0.2.0', latest: 'v0.2.0', newer: false }, 'Up to date'), ['current', false, 'There is no newer release to update to.', false]);
  assert.deepEqual(await shown({ running: 'v0.2.0-rc1', latest: 'v0.2.0', newer: false }, 'Latest: v0.2.0'), ['unknown', true, 'v0.2.0', false]);
  assert.deepEqual(await shown({ running: '', latest: 'v0.2.0', newer: false }, 'Latest: v0.2.0'), ['unknown', true, 'v0.2.0', false]);
  assert.deepEqual(await shown({ running: 'v0.1.0', latest: 'v0.2.0', newer: true }, 'v0.2.0 available'), ['newer', true, 'v0.2.0', true]);
  await page.locator('#update-way .segment[data-way=source]').click();
  await page.locator('label[for=release-daily] .switch').click(); await page.locator('#notice').filter({ hasText: 'The daily check is on' }).waitFor(); await settled();
  assert(await page.locator('#release-daily').isChecked(), 'the daily check did not turn on');
  await page.locator('label[for=release-daily] .switch').click(); await page.locator('#notice').filter({ hasText: 'The daily check is off' }).waitFor(); await settled();
  assert(!(await page.locator('#release-daily').isChecked()), 'the daily check did not turn off');
  // Backups (ADR 0015): none yet; Back up now makes one, checked and listed;
  // the schedule is saved; past the fresh window the phone is asked, and the
  // copy downloads whole. Activity says all three under Backups.
  await page.locator('.rail-item[data-page=backups]').click(); await page.waitForURL(config.Origin + '/backups'); await page.locator('#backups-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'Backups'); assert(!(await page.locator('#installation-panel').isVisible()));
  assert.equal(await page.locator('#backup-pill').textContent(), 'No copy yet'); assert(await page.locator('#backup-copies-empty').isVisible(), 'no word that there is no copy');
  assert.match(await page.locator('#backup-folder').textContent(), /[\\/]backups$/); assert(await page.locator('#rail-backup').isHidden() && await page.locator('#backup-unlisted').isHidden());
  assert.deepEqual([await page.locator('#backup-every').inputValue(), await page.locator('#backup-keep').inputValue()], ['day', '14']);
  await page.locator('#backup-now').click(); await page.locator('#backup-pill').filter({ hasText: /^Checked$/ }).waitFor(); await settled();
  assert.match(await page.locator('#backup-state').textContent(), /^Made .+, read back and opened with this installation’s key\.$/);
  assert.equal(await page.locator('#backup-now').getAttribute('aria-disabled'), 'true', 'Back up now did not wait a minute'); assert.match(await page.locator('#backup-now-label').textContent(), /^Back up again in \d+ s$/);
  const copyRow = page.locator('#backup-copies .backup-copy'); assert.equal(await copyRow.count(), 1);
  const copyName = await copyRow.getAttribute('data-copy'); assert.match(copyName, /^keybash-\d{8}T\d{6}Z\.backup$/); assert(await page.locator('#backup-copies-empty').isHidden());
  await page.locator('#backup-every').selectOption('week'); await page.locator('#backup-keep').selectOption('30'); await page.locator('#backup-save').click();
  await page.locator('#notice').filter({ hasText: 'Saved: a copy every week, keeping the newest 30.' }).waitFor(); await settled();
  assert.match(await page.locator('#backup-next').textContent(), /^The next copy is due .+\.$/);
  await lapse();
  const downloaded = page.waitForEvent('download');
  await copyRow.getByRole('button', { name: /^Download/ }).click(); await stepUp(otp());
  const file = await downloaded; assert.equal(file.suggestedFilename(), copyName);
  const savedBytes = readFileSync(await file.path()), listed = (await (await page.request.get(config.Origin + '/api/backups', { headers: await withKey(page) })).json()).copies;
  assert.equal(statSync(await file.path()).size, listed[0].size, 'the download is not the whole copy'); assert(savedBytes.includes('keybash-custody-backup-v1'), 'the download is not a backup file');
  await page.locator('#notice').filter({ hasText: `Downloaded ${copyName}` }).waitFor(); await settled();
  // What a copy went on past, what stopped one, and copies whose date says
  // nothing: a failing disk and a wrong clock, as the server tells them.
  const told = async (change, check) => {
    await page.route('**/api/backups', async route => { const answer = await route.fetch(), body = await answer.json(); await route.fulfill({ response: answer, json: { ...body, ...change(body) } }); });
    await page.locator('.rail-item[data-page=installation]').click(); await page.waitForURL(config.Origin + '/installation');
    await page.locator('.rail-item[data-page=backups]').click(); await page.waitForURL(config.Origin + '/backups');
    await check(); await page.unroute('**/api/backups');
  };
  const pill = (state, words) => page.locator(`#backup-pill[data-state=${state}]`).filter({ hasText: words }).waitFor();
  await told(() => ({ blocks: 2, looks: 1 }), async () => {
    await pill('warn', /^Made, damage found$/); assert(await page.locator('#rail-backup').isHidden(), 'a copy that was made is marked as failed');
    assert.match(await page.locator('#backup-state').textContent(), /^Made .+ key\. Part of the Activity record is damaged: it was copied as it is\. How some people’s pages look was damaged: .+ Check this server’s disk\.$/);
  });
  await told(() => ({ outcome: 'store-server' }), async () => {
    await pill('warn', /^Failed$/); await page.locator('#rail-backup').waitFor({ state: 'visible' });
    assert.match(await page.locator('#backup-state').textContent(), /^The last copy failed, .+\. Keybash’s database is damaged: a server’s record does not read\. .+restore the newest copy below\.$/);
  });
  await told(body => ({ outcome: '', copies: body.copies.map(copy => ({ ...copy, ahead: true })) }), async () => {
    await pill('unknown', /^Kept$/); assert.match(await page.locator('#backup-state').textContent(), /their age is not known/);
    assert.match(await copyRow.locator('.record-meta').textContent(), / · dated ahead of this server’s clock, so its age is not known$/);
  });
  // A page asked for while another still loads shows right after it, the last
  // one asked for; and so does the page that Back returns to.
  const slowly = async meanwhile => {
    let release; const held = new Promise(done => { release = done; });
    await page.route('**/api/installation', async route => { await held; await route.continue(); });
    await page.locator('.rail-item[data-page=installation]').click(); await page.waitForURL(config.Origin + '/installation');
    await meanwhile();
    const loaded = page.waitForResponse(config.Origin + '/api/backups'); release(); await loaded; await settled();
    await page.unroute('**/api/installation');
    assert.equal(new URL(page.url()).pathname, '/backups'); assert(await page.locator('#backups-panel').isVisible() && await page.locator('#installation-panel').isHidden(), 'the page asked for does not show');
  };
  await slowly(async () => { for (const next of ['alerts', 'backups']) await page.locator(`.rail-item[data-page=${next}]`).click(); });
  await slowly(() => page.goBack());
  await page.locator('.rail-item[data-page=activity]').click(); await page.waitForURL(config.Origin + '/activity'); await page.locator('#activity-panel').waitFor({ state: 'visible' }); await settled();
  await checkBackdrop(page, 'room', 'Activity');
  await page.locator('#activity-tabs').getByRole('tab', { name: 'Keybash', exact: true }).click(); await settled();
  await page.locator('#activity-subtabs').getByRole('button', { name: 'Backups', exact: true }).click(); await page.locator('.activity-entry').nth(2).waitFor(); await settled();
  assert.deepEqual(await page.locator('.activity-sentence').allTextContents(), [`${config.Username} downloaded the backup ${copyName}`, `${config.Username} set backups to every week, keeping the newest 30`, `${config.Username} made a backup, ${copyName}`]);
  await page.route('**/api/activity', async route => { const answer = await route.fetch(), body = await answer.json();
    for (const entry of body.entries) if (entry.kind === 'backup-made') entry.detail = { ...entry.detail, blocks: '2', looks: '1' };
    await route.fulfill({ response: answer, json: body }); });
  await page.locator('#activity-subtabs').getByRole('button', { name: 'Updates', exact: true }).click(); await settled();
  await page.locator('#activity-subtabs').getByRole('button', { name: 'Backups', exact: true }).click(); await page.locator('.activity-entry').nth(2).waitFor(); await settled();
  assert.equal(await page.locator('.activity-sentence').nth(2).textContent(), `${config.Username} made a backup, ${copyName}; part of the Activity record is damaged and was copied as it is; how some people’s pages look was damaged and left out`);
  await page.unroute('**/api/activity');
  await page.locator('.rail-item[data-page=installation]').click(); await page.waitForURL(config.Origin + '/installation'); await page.locator('#installation-panel').waitFor({ state: 'visible' }); await settled();
  // A phone: one bar naming the page, the content within the first 120 px, no
  // sideways scroll, and the menu behind one button that the keyboard opens,
  // Escape closes and a link leaves.
  await page.setViewportSize({ width: 390, height: 844 });
  const toggle = page.locator('#menu-toggle');
  await checkBackdrop(page, '', 'a phone');
  assert(await toggle.isVisible(), 'no menu button on a phone'); assert.equal(await toggle.getAttribute('aria-expanded'), 'false'); assert.equal(await page.locator('#rail-page').textContent(), 'Installation');
  assert(!(await page.locator('.rail-item[data-page=users]').isVisible()) && !(await page.locator('#logout').isVisible()) && !(await page.locator('.topbar').isVisible()), 'the phone menu or breadcrumb shows unasked');
  assert((await page.locator('h1').boundingBox()).y <= 120, 'phone content starts below the first 120 px');
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), 'the phone page scrolls sideways');
  await toggle.focus(); await page.keyboard.press('Enter');
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true'); assert(await page.locator('#logout').isVisible(), 'Sign out is not in the phone menu');
  await page.keyboard.press('Tab'); assert.equal(await page.evaluate(() => document.activeElement.dataset.page), 'users');
  await page.keyboard.press('Escape'); assert.equal(await toggle.getAttribute('aria-expanded'), 'false'); assert.equal(await page.evaluate(() => document.activeElement.id), 'menu-toggle');
  assert(!(await page.locator('.rail-item[data-page=users]').isVisible()), 'Escape left the phone menu open');
  // In the phone's menu the scheme has a row of its own, its words beside its
  // icons, each a finger's 44 px; a choice there is the bar's too.
  await toggle.click(); const railScheme = page.locator('.rail-foot .scheme');
  assert(await railScheme.isVisible(), 'the phone menu has no scheme');
  assert.deepEqual(await railScheme.locator('.scheme-word').evaluateAll(words => words.map(word => word.checkVisibility() ? word.textContent : '')), ['System', 'Light', 'Dark'], 'the phone menu hides the schemes\' words');
  assert((await railScheme.locator('.scheme-option').evaluateAll(options => options.map(option => option.getBoundingClientRect().height))).every(height => height >= 44), 'a scheme on a phone is smaller than a finger');
  looked = lookSaved(); await scheme('.rail-foot', 'dark').click(); await looked;
  assert.deepEqual(await schemes(), ['dark', 'dark', 'dark'], 'the phone menu\'s choice is not the bar\'s');
  looked = lookSaved(); await scheme('.rail-foot', 'system').click(); await looked;
  assert.deepEqual(await schemes(), ['system', 'system', 'system'], 'the phone menu could not choose System');
  await page.keyboard.press('Escape');
  await toggle.click(); await page.locator('.rail-item[data-page=account]').click(); await page.waitForURL(config.Origin + '/account'); await page.locator('#account-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await toggle.getAttribute('aria-expanded'), 'false'); assert.equal(await page.locator('#rail-page').textContent(), 'Your account');
  // The narrowest phones as well: the Account page fits 320 px. Its grid once
  // took its widest panel's own width and scrolled sideways there.
  await page.setViewportSize({ width: 320, height: 700 }); await settled();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), 'the Account page scrolls sideways at 320 px');
  await page.setViewportSize({ width: 1280, height: 1100 });
  // Completing sign-in counts as fresh proof for ten minutes; let it lapse.
  // New recovery codes then need the phone's code alone: a wrong one is asked
  // again, the right one makes them, and the prompt holds nothing after.
  await lapse();
  assert.equal((await api('/api/mfa/recovery', {})).status(), 428, 'fresh factor bypass');
  await page.locator('#regenerate-recovery').click();
  // Clocks 28 seconds apart are not blamed; 32 and 45 seconds are, by fives.
  // The amounts and their edges are pinned in clock.test.mjs.
  await skew(28); await stepUp(otp(Math.floor(seconds / 30) + 7)); await page.locator('#stepup-error').filter({ hasText: 'not accepted' }).waitFor(); assert.equal(await clockSays('stepup-error'), '');
  await skew(32); await stepUp(otp(Math.floor(seconds / 30) + 8)); await page.locator('#stepup-error').filter({ hasText: '30 seconds ahead of' }).waitFor(); assert.equal(await clockSays('stepup-error'), '30 seconds ahead of');
  await skew(45); await stepUp(otp(Math.floor(seconds / 30) + 9)); await page.locator('#stepup-error').filter({ hasText: '45 seconds ahead of' }).waitFor(); assert.equal(await clockSays('stepup-error'), '45 seconds ahead of'); await skew(null);
  assert.equal(await page.locator('#stepup-dialog input').count(), 1, 'step-up asked for more than the code'); assert(await page.locator('#stepup-dialog .stepup-passkey').isHidden(), 'a copy under an address offered a passkey to confirm'); assert(!(await page.locator('#recovery').isVisible()));
  await stepUp(otp()); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#stepup-dialog').evaluate(el => el.open), false); assert.equal(await page.locator('#stepup-code').inputValue(), '');
  codes = (await page.locator('#recovery-codes').inputValue()).split('\n'); assert.equal(codes.length, 10);
  await page.locator('#saved-recovery').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#recovery-codes').inputValue(), '');
  if (config.Screenshot) await page.screenshot({ path: config.Screenshot });
  // A failed request cannot claim that it worked.
  await page.route(config.Origin + '/api/mfa/recovery', route => route.fulfill({ status: 503, body: 'synthetic failure' }));
  await page.locator('#regenerate-recovery').click(); await page.locator('#notice').filter({ hasText: 'did not go through' }).waitFor(); await settled();
  assert(!(await page.locator('#recovery').isVisible()));
  await page.unroute(config.Origin + '/api/mfa/recovery');
  // Cancelling the code prompt changes nothing and says so.
  await lapse(); await page.locator('#regenerate-recovery').click();
  await page.locator('#stepup-dialog').waitFor({ state: 'visible' }); await page.locator('#stepup-cancel').click(); await page.locator('#notice').filter({ hasText: 'Confirmation cancelled' }).waitFor(); await settled();
  assert(!(await page.locator('#recovery').isVisible()));
  const cookie = (await context.cookies()).find(c => c.name === '__Host-keybash-session'); assert(cookie?.secure && cookie.httpOnly && cookie.sameSite === 'Strict');
  // The browser is known for 30 days (ADR 0028), also once signed out.
  const known = async () => (await context.cookies()).find(c => c.name === '__Host-keybash-browser');
  const mark = await known(), days = (mark?.expires - Date.now() / 1000) / 86400; assert(mark?.secure && mark.httpOnly && mark.sameSite === 'Strict' && days > 29 && days < 30.1, 'a signed-in browser is not known for 30 days');
  await keepsOnlyItsKey(page); assert.equal(await page.evaluate(() => document.cookie), '');
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); assert.equal((await known())?.value, mark.value, 'signing out forgot the browser'); await login(); await page.locator('#challenge').waitFor({ state: 'visible' }); await settled();
  await alone(); await checkBackdrop(page, 'print', 'the code page'); await page.locator('#focus-logout').click(); await page.waitForURL(config.Origin + '/login'); await login(); await page.locator('#challenge').waitFor({ state: 'visible' });
  assert.equal((await page.request.get(config.Origin + '/api/access', { headers: await withKey(page) })).status(), 403);
  // The code is typed straight into the six boxes, with no click into them, and
  // goes by itself as the sixth digit arrives.
  await fixture('tick'); assert.equal(await page.evaluate(() => document.activeElement.id), 'factor-code', 'the code needs a click first');
  await page.keyboard.type(otp()); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  await fixture('restart'); assert.equal((await page.request.get(config.Origin + '/api/session', { headers: await withKey(page) })).status(), 401, 'restart retained session');
  await page.goto(config.Origin + '/login'); await login(); await page.locator('#factor-code').fill(otp()); await page.locator('#notice').filter({ hasText: 'Not accepted' }).waitFor(); await settled();
  // The gateway dates every answer, and with clocks that agree a refusal
  // blames no clock. About four minutes behind, as the maintainer's test VM
  // was (269 s) after its host slept, it says so; 250 s keeps clear of the
  // half minute where four minutes round to five.
  assert.match((await page.request.get(config.Origin + '/api/session', { headers: await withKey(page) })).headers().date ?? '', /^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/, 'the gateway sent no Date');
  assert.equal(await clockSays(), '', 'agreeing clocks were blamed');
  await skew(-250); await page.locator('#factor-code').fill(otp(Math.floor(seconds / 30) + 7)); await page.locator('#notice').filter({ hasText: '4 minutes behind' }).waitFor(); await settled();
  assert.match(await page.locator('#notice').textContent(), /^Not accepted, or your session ended\. Check the code, and sign in again if needed\. The Keybash server’s clock/); assert.equal(await clockSays(), '4 minutes behind'); await skew(null);
  // The fifth wrong code in a row makes the next one wait, though it is right,
  // and the page says how long and what to do (ADR 0033). The recovery code
  // after it waits for nothing.
  for (let wrong = 3; wrong <= 5; wrong++) { await page.locator('#factor-code').fill(otp(Math.floor(seconds / 30) + 7)); await page.locator('#notice').filter({ hasText: 'Not accepted' }).waitFor(); await settled(); }
  await page.locator('#factor-code').fill(otp()); await page.locator('#notice').filter({ hasText: 'Too many wrong codes' }).waitFor(); await settled();
  assert.match(await page.locator('#notice').textContent(), /so the next one waits 1 minute\. A recovery code works now\. If the wrong codes were not yours, someone knows your password/);
  assert(await page.locator('#notice').evaluate(el => el.scrollWidth <= el.clientWidth), 'the wait is cut off');
  // A recovery code pasted into the boxes turns them into one plain field, and
  // waits for Continue.
  await page.locator('#factor-code').fill(codes[0]); assert.equal(await page.locator('#challenge').getAttribute('data-code'), 'recovery', 'a recovery code stayed in the boxes');
  assert.equal(await page.locator('#factor-code').inputValue(), codes[0]); await page.locator('#factor button').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#account').textContent(), config.Username, 'the restart lost the account');
  // The administrator invites someone, who chooses their own password with the
  // one-time code and lands where their role allows: without servers, an
  // auditor sees Activity and Account, and lands on Activity.
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await page.locator('#users-panel').waitFor({ state: 'visible' }); await settled();
  const me = page.locator('.person', { hasText: config.Username });
  assert.equal(await me.locator('.record-badge').textContent(), 'You'); assert.equal(await me.getByRole('button').count(), 0, 'an administrator could change their own account');
  await lapse(); await page.locator('#invite-person').click(); await page.locator('#invite-dialog').waitFor({ state: 'visible' });
  await page.locator('#invite-name').fill('invitee'); await page.locator('#invite-dialog input[value=auditor]').check(); await page.locator('#invite-form button[type=submit]').click();
  await stepUp(otp()); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  invite = await page.locator('#person-code').textContent(); assert.match(invite, /^[A-Za-z0-9_-]{43}$/);
  await page.locator('#close-code').click(); await page.waitForFunction(() => document.getElementById('person-code').textContent === '');
  const invited = page.locator('.person', { hasText: 'invitee' });
  assert.equal(await invited.locator('.person-state').textContent(), 'Invited'); assert.equal(await invited.locator('.record-meta').textContent(), 'Auditor');
  // A new code for someone still invited replaces the first, and its dialog
  // gives the invite's steps. A person's actions are on their own page.
  await invited.getByRole('link', { name: 'Open', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'invitee'); assert.equal(await page.locator('#back-link').textContent(), 'People');
  await page.locator('#person-card').getByRole('button', { name: 'New code', exact: true }).click(); assert.equal(await page.locator('#delete-title').textContent(), 'Make a new invite code?');
  await page.locator('#confirm-delete').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#code-title').textContent(), 'New invite code for invitee'); assert.match(await page.locator('#code-steps').textContent(), /they choose I have an invite/);
  const replaced = invite; invite = await page.locator('#person-code').textContent(); assert.match(invite, /^[A-Za-z0-9_-]{43}$/); assert.notEqual(invite, replaced);
  await page.locator('#close-code').click();
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login');
  await page.locator('#show-claim').click(); await page.locator('#claim').waitFor({ state: 'visible' }); assert(!(await page.locator('#signin').isVisible()));
  await page.locator('#claim-user').fill('invitee'); await page.locator('#claim-code').fill(replaced); await page.locator('#claim-password').fill(inviteePassword); await page.locator('#claim-confirm').fill(inviteePassword); await page.locator('#claim button').click();
  await page.locator('#notice').filter({ hasText: 'use the newest code' }).waitFor(); await settled();
  // A code cut short is refused on the page before it costs an attempt, and
  // only its field is cleared; a code pasted with spaces around it is accepted.
  let claims = 0; page.on('request', request => { if (request.url() === config.Origin + '/api/invite') claims++; });
  await page.locator('#claim-user').fill('invitee'); await page.locator('#claim-code').fill(invite.slice(0, 40)); await page.locator('#claim-password').fill(inviteePassword); await page.locator('#claim-confirm').fill(inviteePassword); await page.locator('#claim button').click();
  await page.locator('#notice').filter({ hasText: 'code is incomplete' }).waitFor(); assert.equal(claims, 0, 'an incomplete code was sent');
  assert.equal(await page.locator('#claim-code').inputValue(), ''); assert.equal(await page.locator('#claim-password').inputValue(), inviteePassword);
  await page.locator('#claim-code').fill('  ' + invite + ' '); await page.locator('#claim button').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#enroll').waitFor({ state: 'visible' }); await settled();
  assert(!(await page.locator('#setup-proof').isVisible()), 'the invite was asked for again');
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); inviteSeed = await page.locator('#seed').textContent(); assert.match(inviteSeed, /^[A-Z2-7]{32}$/); await settled();
  await page.locator('#enrollment-code').fill(otp(Math.floor(seconds / 30), inviteSeed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'Activity'); assert.deepEqual(await page.locator('.rail-item:visible').evaluateAll(items => items.map(item => item.dataset.page)), ['activity', 'account']);
  await page.locator('.activity-entry').first().waitFor(); assert(await page.locator('#activity-broken').isHidden(), 'the record says it broke');
  assert.match((await page.locator('.activity-sentence').allTextContents()).join('\n'), /invited invitee/, 'the auditor could not read who was invited');
  assert.match((await page.locator('.activity-sentence').allTextContents()).join('\n'), /Five wrong authenticator codes or more in a row for alice \(once\): the next one has to wait, and someone may know the password/, 'Activity does not say somebody may know a password');
  assert.equal((await page.request.get(config.Origin + '/api/access', { headers: await withKey(page) })).status(), 403, 'an auditor reached servers');
  assert.equal((await page.request.get(config.Origin + '/api/users', { headers: await withKey(page) })).status(), 403, 'an auditor listed accounts');
  // A reset of an active account: its dialog says to sign in as usual, and the
  // person does so with their own password, then sets up a new phone with the
  // code, pasted with spaces around it.
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); await login(); await fixture('tick');
  await page.locator('#factor-code').fill(otp()); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await page.locator('#users-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('.person', { hasText: 'invitee' }).getByRole('link', { name: 'invitee', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#person-card').getByRole('button', { name: 'Reset access…', exact: true }).click(); await page.locator('#reset-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#reset-dialog input[value=phone]').isChecked(), true); assert.equal(await page.locator('#reset-submit').textContent(), 'Make authenticator code');
  await page.locator('#reset-submit').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#code-title').textContent(), 'New authenticator code for invitee'); assert.match(await page.locator('#code-steps').textContent(), /sign in as usual/);
  resetCode = await page.locator('#person-code').textContent(); assert.match(resetCode, /^[A-Za-z0-9_-]{43}$/); await page.locator('#close-code').click();
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login');
  await page.locator('#username').fill('invitee'); await page.locator('#password').fill(inviteePassword); await page.locator('#signin button[type=submit]').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#enroll').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#setup-proof').isVisible(), 'a reset account was not asked for its code'); assert(!(await page.locator('#setup-first').isVisible()), 'a user is told of the bootstrap code');
  await page.locator('#enroll-setup').fill(' ' + resetCode + ' '); await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); await settled();
  resetSeed = await page.locator('#seed').textContent(); assert.match(resetSeed, /^[A-Z2-7]{32}$/); assert.notEqual(resetSeed, inviteSeed);
  await page.locator('#enrollment-code').fill(otp(Math.floor(seconds / 30), resetSeed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  // A forgotten password: the administrator's code alone is refused, and with
  // the current code from the person's phone it sets a new password and signs
  // them in; the old password no longer works.
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); await login(); await fixture('tick');
  await page.locator('#factor-code').fill(otp()); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await page.locator('#users-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('.person', { hasText: 'invitee' }).getByRole('link', { name: 'invitee', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#person-card').getByRole('button', { name: 'Reset access…', exact: true }).click(); await page.locator('#reset-dialog').waitFor({ state: 'visible' });
  await page.locator('#reset-dialog input[value=password]').check(); assert.equal(await page.locator('#reset-submit').textContent(), 'Make password code');
  await page.locator('#reset-submit').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#code-title').textContent(), 'Password reset code for invitee'); assert.match(await page.locator('#code-steps').textContent(), /they choose Forgot password\?/);
  passwordCode = await page.locator('#person-code').textContent(); assert.match(passwordCode, /^[A-Za-z0-9_-]{43}$/); await page.locator('#close-code').click();
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login');
  await page.locator('#show-recover').click(); await page.locator('#recover').waitFor({ state: 'visible' }); assert(!(await page.locator('#signin').isVisible()));
  const recover = async factor => { await page.locator('#recover-user').fill('invitee'); await page.locator('#recover-code').fill(' ' + passwordCode + ' '); await page.locator('#recover-phone-code').fill(factor); await page.locator('#recover-password').fill(inviteeNewPassword); await page.locator('#recover-confirm').fill(inviteeNewPassword); await page.locator('#recover button').click(); };
  // A refused reset blames the clocks only for a six-digit code.
  await skew(-3 * 3600); await recover('not-a-code'); await page.locator('#notice').filter({ hasText: 'did not match' }).waitFor(); await settled(); assert.equal(await clockSays(), '', 'a code that is no code blamed the clocks');
  await recover(otp(Math.floor(seconds / 30) + 7, resetSeed)); await page.locator('#notice').filter({ hasText: '3 hours behind' }).waitFor(); await settled();
  assert.match(await page.locator('#notice').textContent(), /^That did not match\./); assert.equal(await clockSays(), '3 hours behind'); await skew(null);
  await fixture('tick'); await recover(otp(Math.floor(seconds / 30), resetSeed));
  await page.waitForURL(config.Origin + '/'); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(); assert.equal(await page.locator('h1').textContent(), 'Activity');
  // A page shows before its program has come: a Sign out that hears no press is not there yet.
  let send; const sent = new Promise(resolve => { send = resolve; });
  await page.route(config.Origin + '/custody.mjs', async route => { await sent; await route.continue(); });
  await page.goto(config.Origin + '/', { waitUntil: 'commit' });
  await page.waitForFunction(() => document.getElementById('logout') && document.styleSheets.length === document.querySelectorAll('link[rel=stylesheet]').length);
  assert.deepEqual([await page.locator('.rail').isVisible(), await page.locator('#logout').isVisible()], [true, false], 'Sign out shows before a press on it is heard');
  send(); await page.locator('#logout').waitFor({ state: 'visible' }); await page.unroute(config.Origin + '/custody.mjs'); await settled();
  // Sign out pressed while a page is still on its way is not lost: it says so,
  // and follows as soon as the page has come.
  let bring; const brought = new Promise(resolve => { bring = resolve; });
  await page.locator('.rail-item[data-page=account]').click(); await page.waitForURL(config.Origin + '/account'); await settled();
  await page.route(config.Origin + '/api/activity', async route => { await brought; await route.continue(); });
  await page.locator('.rail-item[data-page=activity]').click(); await page.waitForFunction(() => document.body.hasAttribute('data-busy'));
  assert.equal(await page.locator('#logout').isEnabled(), true, 'Sign out is dead while a page loads');
  await page.locator('#logout').click(); await page.locator('#notice').filter({ hasText: 'Signing out.' }).waitFor();
  bring(); await page.waitForURL(config.Origin + '/login'); await page.unroute(config.Origin + '/api/activity');
  assert.equal((await context.cookies()).some(c => c.name === '__Host-keybash-session'), false, 'the session outlived Sign out');
  assert.equal((await page.request.post(config.Origin + '/api/session', { headers: await withKey(page, { Origin: config.Origin, 'Content-Type': 'application/json' }), data: { username: 'invitee', password: inviteePassword } })).status(), 401, 'the forgotten password still signs in');
  // The switch under the boxes asks for a recovery code, and back again.
  await login(); const challenge = page.locator('#challenge'); await challenge.locator('.code-switch').click();
  assert.deepEqual(await challenge.evaluate(card => [card.dataset.code, document.activeElement.id, document.getElementById('factor-code').inputMode]), ['recovery', 'factor-code', 'text']);
  // A refused recovery code does not depend on the time, so the clocks are not blamed.
  await skew(-250); await page.keyboard.type(codes[0]); await page.locator('#factor button').click(); await page.locator('#notice').filter({ hasText: 'Not accepted' }).waitFor(); await settled();
  assert.equal(await clockSays(), '', 'a recovery code blamed the clocks'); await skew(null);
  await challenge.locator('.code-switch').click(); assert.deepEqual(await challenge.evaluate(card => [card.dataset.code, document.getElementById('factor-code').inputMode]), ['phone', 'numeric']);
  assert.deepEqual(errors, []); assert.deepEqual(external, []); assert.deepEqual(secretURLs, []);
  console.log('Browser custody: bootstrap, mandatory MFA, phone navigation, code-only step-up, invites and each person\'s own page, roles and resets, forgotten password, restart, replay refusal and failure handling passed');
} catch (error) { console.log(error.code === 'ERR_ASSERTION' ? error.message : error.name, 'at line', (error.stack ?? '').match(/custody-browser-test\.mjs:(\d+)/)?.[1] ?? '?'); throw new Error('browser custody checks failed'); }
finally { await context.close(); await browser.close(); }
