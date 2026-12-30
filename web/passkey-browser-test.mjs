import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { withKey } from './page-key-check.mjs';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
// Passkeys on the pages (ADR 0022 part 2), with Chromium's virtual
// authenticator, on a copy reached by a name on port 443, which no browser
// writes in Host or Origin: the browser maps keybash.test to the test's own
// loopback server and its port, and to nothing else.
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(config.Origin, 'https://keybash.test');
const address = config.Address; assert.match(address, /^127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({ headless: true, args: [`--host-resolver-rules=MAP keybash.test ${address}`], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const errors = [], external = [];
// The gateway's clock moves only when the test moves it.
let shift = 0;
async function advance(seconds) {
  const response = await devices[0].page.evaluate(async ([seconds, control]) => (await fetch(`/__fixture/advance?seconds=${seconds}`, { method: 'POST', headers: { 'X-Fixture-Control': control } })).status, [seconds, config.Control]);
  assert.equal(response, 204); shift += seconds;
}
function otp(seed) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(Math.floor((config.Unix + shift) / 30)));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
// One device: its own browser profile and its own authenticator, which
// verifies its person at once (as a fingerprint would).
const devices = [];
async function device(synced = false) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  const sent = [];
  context.on('request', request => { const url = request.url(); if (/^(https?|wss?):/.test(url) && !url.startsWith(config.Origin + '/')) external.push(url); else if (request.method() === 'POST') sent.push(new URL(url).pathname); });
  // Chromium's virtual authenticator answers the browser's list in the name
  // field at once, where a person would pick from it. A device marked "button
  // only" stands for a browser without that list, so its button is tested.
  // The device also keeps what the page asks its browser for, and a device
  // marked "no handle" stands for a passkey that does not say whose it is.
  await context.addInitScript(() => {
    if (localStorage.getItem('fixture-button-only') === '1') PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    const keep = asked => localStorage.setItem('fixture-asked', JSON.stringify([...JSON.parse(localStorage.getItem('fixture-asked') ?? '[]'), asked]));
    const { create, get } = navigator.credentials;
    navigator.credentials.create = function (options) {
      const key = options?.publicKey, chosen = key?.authenticatorSelection;
      keep({ kind: 'create', rp: key?.rp?.id, verification: chosen?.userVerification, resident: chosen?.residentKey, requireResident: chosen?.requireResidentKey, attestation: key?.attestation, algorithms: key?.pubKeyCredParams?.map(p => p.alg) });
      return create.call(this, options);
    };
    navigator.credentials.get = async function (options) {
      keep({ kind: 'get', rp: options?.publicKey?.rpId, verification: options?.publicKey?.userVerification });
      const credential = await get.call(this, options);
      if (localStorage.getItem('fixture-no-handle') === '1' && credential?.response) Object.defineProperty(credential.response, 'userHandle', { value: null });
      return credential;
    };
  });
  const page = await context.newPage(); page.on('pageerror', error => errors.push(`${error.name}: ${error.message}`));
  const cdp = await context.newCDPSession(page); await cdp.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, defaultBackupEligibility: synced, defaultBackupState: synced } });
  const held = async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length;
  const one = { context, page, cdp, authenticatorId, held, sent }; devices.push(one);
  return one;
}
const settled = page => page.waitForFunction(() => !document.body.hasAttribute('data-busy') && document.body.dataset.loaded !== undefined);
const buttonOnly = (page, on) => page.evaluate(on => localStorage.setItem('fixture-button-only', on ? '1' : '0'), on);
// Pictures of the pages, only when asked for, to look at their design.
const shot = async (page, name) => { if (process.env.KEYBASH_PASSKEY_SHOTS) await page.screenshot({ path: `${process.env.KEYBASH_PASSKEY_SHOTS}/${name}.png` }); };
const said = page => page.locator('#notice').textContent();
// A request from the page itself: only the browser resolves keybash.test.
const session = async page => page.evaluate(async headers => { const r = await fetch('/api/session', { headers }); return r.ok ? r.json() : r.status; }, await withKey(page));
async function open(page, name) { await page.locator(`.rail-item[data-page=${name}]`).click(); await page.waitForURL(new RegExp(`/${name}$`)); await settled(page); }
const rows = page => page.locator('#passkey-list .passkey .record-name').allTextContents();
// Adding one asks for a proof of its own, however fresh another is: how gives it.
async function addPasskey(page, name, how) {
  await page.locator('#passkey-add').click(); await page.locator('#passkey-dialog').waitFor({ state: 'visible' });
  await page.locator('#passkey-name').fill(name); await page.locator('#passkey-submit').click();
  if (!how) return;
  await page.locator('#stepup-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#stepup-lasts').textContent(), 'Changes like this one ask every time.');
  await how(page); await page.locator('#stepup-dialog').waitFor({ state: 'hidden' });
}
let stage = 'setup';
try {
  const laptop = await device(), { page } = laptop;
  await page.goto(config.Origin + '/login'); await page.locator('#bootstrap').waitFor({ state: 'visible' });
  // A copy nobody has set up offers no passkey yet.
  assert(await page.locator('#passkey-signin').isHidden(), 'a passkey was offered before setup');
  await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' });
  const seed = (await page.locator('#seed').textContent()).replace(/\s/g, '');
  await page.locator('#enrollment-code').fill(otp(seed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' });
  await page.locator('#saved-recovery').click(); await page.locator('#choose').waitFor({ state: 'visible' });
  await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);

  stage = 'the list';
  await open(page, 'account');
  assert(await page.locator('#passkeys-part').isVisible() && await page.locator('#passkeys-unnamed').isHidden(), 'a copy with a name hid its passkeys');
  assert.deepEqual(await rows(page), []);
  assert.equal(await page.locator('#account-factors').textContent(), 'Signs in with a password and an authenticator app.');
  assert.match(await page.locator('#passkeys-lead').textContent(), /^A passkey signs you in with your fingerprint, face or device PIN/);
  assert.equal(await page.locator('#passkey-add').getAttribute('aria-disabled'), 'false');

  stage = 'a name first';
  // A name the server would refuse stops before the browser makes anything.
  await addPasskey(page, '   ');
  await page.locator('#passkey-dialog .dialog-notice').filter({ hasText: 'A passkey’s name is 1 to 40 characters.' }).waitFor();
  assert.equal(await laptop.held(), 0, 'a passkey was made for a refused name');
  await page.locator('#passkey-cancel').click();

  stage = 'add';
  // Setting up the phone just proved it, for everything but another way in.
  const byCode = async page => { await advance(30); await page.locator('#stepup-code').fill(otp(seed)); };
  const byPasskey = page => page.locator('#stepup-dialog[data-passkey] #stepup-passkey').click();
  await addPasskey(page, 'Work laptop', byCode); await page.locator('#passkey-dialog').waitFor({ state: 'hidden' }); await settled(page);
  assert.deepEqual(await rows(page), ['Work laptop']); assert.equal(await laptop.held(), 1);
  assert.equal(await said(page), 'Added Work laptop. It signs you in from now on.');
  assert.equal(await page.locator('.passkey .passkey-kind').textContent(), 'This device only');
  assert.match(await page.locator('.passkey .record-meta').textContent(), /^Added \d{1,2} [A-Z][a-z]{2} \d{4} · not used yet$/);
  assert.equal(await page.locator('#account-factors').textContent(), 'Signs in with a passkey, or with a password and an authenticator app.');
  // The same device again: the browser leaves out what it holds already.
  await addPasskey(page, 'Again', byPasskey);
  await page.locator('#passkey-dialog .dialog-notice').filter({ hasText: 'This device already has a passkey for your account.' }).waitFor();
  assert.equal(await laptop.held(), 1); await page.locator('#passkey-cancel').click();
  assert.deepEqual(await rows(page), ['Work laptop']);

  stage = 'sign in with the button';
  await buttonOnly(page, true);
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); await page.locator('#passkey-signin').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#username').getAttribute('autocomplete'), 'username webauthn');
  await shot(page, 'sign-in');
  // A passkey that does not say whose it is goes no further than the page.
  await page.evaluate(() => localStorage.setItem('fixture-no-handle', '1')); laptop.sent.length = 0;
  await page.locator('#passkey-signin-button').click();
  await page.locator('#notice').filter({ hasText: 'That passkey did not say whose it is. Use another one.' }).waitFor();
  assert.deepEqual(laptop.sent, ['/api/passkey/sign-in/options']); assert.equal(page.url(), config.Origin + '/login');
  await page.evaluate(() => localStorage.removeItem('fixture-no-handle'));
  await page.locator('#passkey-signin-button').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);
  // No code was asked: the passkey is both factors, and a fresh proof.
  assert.equal((await session(page)).stage, 'ready');
  await open(page, 'account');
  assert.match(await page.locator('.passkey .record-meta').textContent(), /· last used [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}, \d{2}:\d{2}$/);

  stage = 'sign in from the name field';
  // The browser's list waits in the username field; picking from it signs in.
  // A browser with no such list says so, and signs in with the button.
  await buttonOnly(page, false);
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login');
  if (await page.evaluate(async () => await PublicKeyCredential.isConditionalMediationAvailable?.() === true)) await page.waitForURL(config.Origin + '/');
  else { console.log('this browser has no passkey list in the username field: the button signs in instead'); await page.locator('#passkey-signin-button').click(); await page.waitForURL(config.Origin + '/'); }
  await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);
  assert.equal((await session(page)).stage, 'ready');
  await open(page, 'account');

  stage = 'confirm with a passkey';
  // Past the ten minutes, a change asks again: the passkey answers.
  await advance(660);
  await page.locator('#regenerate-recovery').click(); await page.locator('#stepup-dialog[data-passkey]').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#stepup-dialog .phone-words').first().textContent(), 'This change needs a passkey or the code from your authenticator app.');
  await page.locator('#stepup-passkey').click(); await page.locator('#recovery').waitFor({ state: 'visible' });
  await page.locator('#saved-recovery').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);

  stage = 'a second device';
  // Signed in with the password and the code, it adds a synced passkey.
  await advance(30);
  const phone = await device(true), other = phone.page;
  await other.goto(config.Origin + '/login'); await buttonOnly(other, true); await other.reload(); await other.locator('#passkey-signin').waitFor({ state: 'visible' });
  await other.locator('#username').fill('alice'); await other.locator('#password').fill(config.Password); await other.locator('#signin button[type=submit]').click();
  await other.waitForURL(config.Origin + '/'); await other.locator('#factor-code').fill(otp(seed)); await other.locator('#vault').waitFor({ state: 'visible' }); await settled(other);
  await open(other, 'account'); await addPasskey(other, 'Phone', byCode); await other.locator('#passkey-dialog').waitFor({ state: 'hidden' }); await settled(other);
  assert.deepEqual(await rows(other), ['Work laptop', 'Phone']);
  await shot(other, 'account');
  await other.locator('#passkey-add').click(); await other.locator('#passkey-dialog').waitFor({ state: 'visible' }); await shot(other, 'add'); await other.locator('#passkey-cancel').click();
  if (process.env.KEYBASH_PASSKEY_SHOTS) {
    await other.emulateMedia({ colorScheme: 'dark' }); await other.waitForTimeout(400); await shot(other, 'account-dark'); await other.emulateMedia({ colorScheme: 'light' });
    await other.setViewportSize({ width: 390, height: 844 }); await other.locator('#passkeys-part').scrollIntoViewIfNeeded(); await shot(other, 'account-phone'); await other.setViewportSize({ width: 1280, height: 900 });
  }
  assert.equal(await other.locator('.passkey[data-passkey] .passkey-kind').nth(1).textContent(), 'Synced');

  stage = 'people and activity';
  await open(page, 'users');
  assert.equal(await page.locator('.person .record-meta').first().textContent(), 'Administrator · 2 passkeys');
  await open(page, 'activity'); await page.locator('.activity-entry').first().waitFor();
  const sentences = await page.locator('.activity-sentence').allTextContents();
  for (const line of ['alice added the passkey Work laptop', 'alice signed in with the passkey Work laptop', 'alice confirmed a change with the passkey Work laptop', 'alice added the passkey Phone']) assert(sentences.includes(line), `Activity lacks “${line}”`);
  assert.equal(sentences.filter(line => line === 'alice signed in with the passkey Work laptop').length, 2, 'both passkey sign-ins were not recorded');

  stage = 'remove';
  // Removing one ends every other session, as for a lost device; this one stays.
  await open(page, 'account');
  await page.locator('.passkey', { hasText: 'Phone' }).getByRole('button', { name: 'Remove' }).click();
  await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Remove this passkey?'); assert.equal(await page.locator('#delete-name').textContent(), 'Phone');
  // New recovery codes issued this session again without the ten minutes,
  // so removing asks again; the passkey answers.
  await page.locator('#confirm-delete').click(); await page.locator('#stepup-dialog[data-passkey]').waitFor({ state: 'visible' });
  await page.locator('#stepup-passkey').click(); await page.locator('#delete-dialog').waitFor({ state: 'hidden' }); await page.locator('#stepup-dialog').waitFor({ state: 'hidden' }); await settled(page);
  assert.deepEqual(await rows(page), ['Work laptop']);
  assert.equal(await said(page), 'Removed Phone. Your other sessions have ended.');
  assert.equal(await session(other), 401, 'the other device stayed signed in');
  // This page carries on with its new session: a change from it goes
  // through (the browser then leaves out the passkey it holds already).
  assert.equal((await session(page)).stage, 'ready');
  await addPasskey(page, 'Spare', byPasskey);
  await page.locator('#passkey-dialog .dialog-notice').filter({ hasText: 'This device already has a passkey for your account.' }).waitFor();
  await page.locator('#passkey-cancel').click(); assert.equal(await laptop.held(), 1);

  stage = 'a removed passkey';
  await other.goto(config.Origin + '/login'); await other.locator('#passkey-signin').waitFor({ state: 'visible' });
  await other.locator('#passkey-signin-button').click();
  await other.locator('#notice').filter({ hasText: 'That passkey did not sign you in.' }).waitFor();
  assert.equal(other.url(), config.Origin + '/login');

  stage = 'reset access says so';
  const made = await page.evaluate(async headers => (await fetch('/api/users', { method: 'POST', headers, body: JSON.stringify({ username: 'bob', role: 'user' }) })).status, await withKey(page, { 'X-Keybash-CSRF': (await session(page)).csrf, 'Content-Type': 'application/json' }));
  assert.equal(made, 200);
  await open(page, 'users'); await page.locator('.person', { hasText: 'bob' }).getByRole('link', { name: 'Open' }).click(); await settled(page);
  await page.locator('#person-card').getByRole('button', { name: 'New code', exact: true }).waitFor();
  assert(await page.locator('#reset-dialog .passkey-words').first().evaluate(words => getComputedStyle(words).display !== 'none'), 'the reset sheet hid what it does to passkeys');
  assert(await page.locator('#reset-dialog .only-words').first().evaluate(words => getComputedStyle(words).display === 'none'), 'the reset sheet spoke of Passkeys only for someone without it');

  stage = 'passkeys only needs two';
  // One passkey is too few: losing it would leave no way in.
  await open(page, 'account'); await page.locator('#passkeys-only').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#passkeys-only-button').getAttribute('aria-disabled'), 'true');
  assert.match(await page.locator('#passkeys-only-text').textContent(), /It needs two passkeys, so one lost device still leaves a way in\.$/);
  // A person may still press it (Playwright would not: it is marked switched off).
  await page.locator('#passkeys-only-button').dispatchEvent('click');
  assert.equal(await said(page), 'Passkeys only needs two passkeys, so one lost device still leaves a way in. Add another first.');
  assert(!(await page.locator('#passkeys-only-dialog').isVisible()));

  stage = 'a second passkey for it';
  // The other device signs in with the password and the code again, and adds one.
  await advance(30);
  await other.goto(config.Origin + '/login'); await other.locator('#passkey-signin').waitFor({ state: 'visible' });
  await other.locator('#username').fill('alice'); await other.locator('#password').fill(config.Password); await other.locator('#signin button[type=submit]').click();
  await other.waitForURL(config.Origin + '/'); await other.locator('#factor-code').fill(otp(seed)); await other.locator('#vault').waitFor({ state: 'visible' }); await settled(other);
  await open(other, 'account'); await addPasskey(other, 'Tablet', byCode); await other.locator('#passkey-dialog').waitFor({ state: 'hidden' }); await settled(other);
  assert.deepEqual(await rows(other), ['Work laptop', 'Tablet']);

  stage = 'turn on passkeys only';
  // With a passkey, in the same request; every other session ends.
  await page.reload(); await settled(page);
  assert.equal(await page.locator('#passkeys-only-button').getAttribute('aria-disabled'), 'false');
  await page.locator('#passkeys-only-button').click(); await page.locator('#passkeys-only-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#passkeys-only-title').textContent(), 'Turn on Passkeys only?'); assert.equal(await page.locator('#passkeys-only-submit').textContent(), 'Turn on with a passkey');
  assert(await page.locator('#passkeys-only-dialog .only-turn-on').isVisible()); assert(!(await page.locator('#passkeys-only-dialog .only-turn-off').isVisible()));
  await shot(page, 'passkeys-only-sheet');
  await page.locator('#passkeys-only-submit').click(); await page.locator('#passkeys-only-dialog').waitFor({ state: 'hidden' }); await settled(page);
  assert.equal(await said(page), 'Passkeys only is on. Your other sessions have ended.');
  assert(await page.locator('#passkeys-only-on').isVisible()); assert.equal(await page.locator('#passkeys-only-button').textContent(), 'Turn off');
  assert.equal(await page.locator('#account-factors').textContent(), 'Signs in with a passkey only.');
  assert.equal((await session(page)).passkeysOnly, true);
  assert.equal(await session(other), 401, 'turning it on left another session open');
  await shot(page, 'passkeys-only');

  stage = 'a passkey alone confirms';
  await advance(660);
  await page.locator('#regenerate-recovery').click(); await page.locator('#stepup-dialog[data-only]').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#stepup-dialog .only-words').textContent(), 'This change needs one of your passkeys.');
  for (const part of ['.code-boxes', '#stepup-submit', '.stepup-foot', '.or-rule', '.phone-words']) assert(!(await page.locator(`#stepup-dialog ${part}`).first().isVisible()), `${part} showed under Passkeys only`);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'stepup-passkey');
  await shot(page, 'passkeys-only-confirm');
  await page.locator('#stepup-passkey').click(); await page.locator('#recovery').waitFor({ state: 'visible' });
  await page.locator('#saved-recovery').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);

  stage = 'the password signs nothing in';
  // The right password gets a wrong one's answer; the page points to a passkey.
  await other.goto(config.Origin + '/login'); await other.locator('#passkey-signin').waitFor({ state: 'visible' });
  await other.locator('#username').fill('alice'); await other.locator('#password').fill(config.Password); await other.locator('#signin button[type=submit]').click();
  await other.locator('#notice').filter({ hasText: 'That username and password did not sign you in. With Passkeys only, sign in with a passkey.' }).waitFor();
  assert.equal(other.url(), config.Origin + '/login');
  await other.locator('#passkey-signin-button').click(); await other.waitForURL(config.Origin + '/'); await other.locator('#vault').waitFor({ state: 'visible' }); await settled(other);

  stage = 'two are kept';
  await open(page, 'account');
  await page.locator('.passkey', { hasText: 'Work laptop' }).getByRole('button', { name: 'Remove' }).click();
  assert.equal(await said(page), 'Keep at least two passkeys while Passkeys only is on: add another, or turn it off first.');
  assert(!(await page.locator('#delete-dialog').isVisible()));

  stage = 'reset access with passkeys only';
  // carol uses Passkeys only: her password would sign nothing in, so her
  // authenticator is the way back, and it turns Passkeys only off.
  assert.equal(await devices[0].page.evaluate(async control => (await fetch('/__fixture/passkeys-only-person', { method: 'POST', headers: { 'X-Fixture-Control': control } })).status, config.Control), 204);
  await open(page, 'users');
  assert.equal(await page.locator('.person', { hasText: 'alice' }).locator('.record-meta').textContent(), 'Administrator · 2 passkeys · Passkeys only');
  assert.equal(await page.locator('.person', { hasText: 'carol' }).locator('.record-meta').textContent(), 'User · 2 passkeys · Passkeys only');
  await page.locator('.person', { hasText: 'carol' }).getByRole('link', { name: 'Open' }).click(); await settled(page);
  assert.match(await page.locator('#person-card .record-meta').first().textContent(), /^Their own passkeys only: 2 passkeys\./);
  await page.locator('#person-card').getByRole('button', { name: 'Reset access…', exact: true }).click(); await page.locator('#reset-dialog').waitFor({ state: 'visible' });
  assert(await page.locator('#reset-dialog input[value=password]').isDisabled(), 'Their password was offered under Passkeys only');
  assert(await page.locator('#reset-dialog .only-words').first().isVisible());
  await shot(page, 'passkeys-only-reset');
  await page.locator('#reset-submit').click(); await page.locator('#stepup-dialog[data-only]').waitFor({ state: 'visible' });
  await page.locator('#stepup-passkey').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled(page);
  await page.locator('#close-code').click();

  stage = 'turn it off';
  // A passkey again; the other session stays: it began with a passkey.
  await open(page, 'account');
  await page.locator('#passkeys-only-button').click(); await page.locator('#passkeys-only-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#passkeys-only-title').textContent(), 'Turn off Passkeys only?');
  assert(await page.locator('#passkeys-only-dialog .only-turn-off').isVisible()); assert(!(await page.locator('#passkeys-only-dialog .only-turn-on').isVisible()));
  await page.locator('#passkeys-only-submit').click(); await page.locator('#passkeys-only-dialog').waitFor({ state: 'hidden' }); await settled(page);
  assert.equal(await said(page), 'Passkeys only is off. Your password and authenticator sign you in again.');
  assert(!(await page.locator('#passkeys-only-on').isVisible())); assert.equal(await page.locator('#passkeys-only-button').textContent(), 'Turn on');
  assert.equal((await session(other)).stage, 'ready', 'turning it off ended another session');

  stage = 'activity says so';
  await open(page, 'activity'); await page.locator('.activity-entry').first().waitFor();
  const told = await page.locator('.activity-sentence').allTextContents();
  for (const line of ['alice turned on Passkeys only: only their passkeys sign them in', 'alice turned off Passkeys only: their password and authenticator sign them in again',
    'The right password for alice was refused, since they use Passkeys only (once): someone knows it']) assert(told.includes(line), `Activity lacks “${line}”`);

  stage = 'what the page asked the browser for';
  // Every passkey is discoverable and verifies its person, with the server's
  // three algorithms; every signature verifies its person; both for this
  // name alone.
  const asked = [];
  for (const one of devices) asked.push(...await one.page.evaluate(() => JSON.parse(localStorage.getItem('fixture-asked') ?? '[]')));
  for (const one of asked) {
    if (one.kind === 'create') assert.deepEqual(one, { kind: 'create', rp: 'keybash.test', verification: 'required', resident: 'required', requireResident: true, attestation: 'none', algorithms: [-8, -7, -257] });
    else assert.deepEqual(one, { kind: 'get', rp: 'keybash.test', verification: 'required' });
  }
  assert(asked.filter(one => one.kind === 'create').length >= 4 && asked.filter(one => one.kind === 'get').length >= 5, `the browsers were asked ${asked.length} times`);

  assert.deepEqual(errors, []); assert.deepEqual(external, []);
  console.log('passkey browser checks passed');
} catch (error) {
  console.log('stage', stage, '-', error.code === 'ERR_ASSERTION' ? error.message : `${error.name}: ${error.message}`, 'at line', (error.stack ?? '').match(/passkey-browser-test\.mjs:(\d+)/)?.[1] ?? '?');
  if (process.env.KEYBASH_PASSKEY_SHOTS) for (const [i, one] of devices.entries()) await one.page.screenshot({ path: `${process.env.KEYBASH_PASSKEY_SHOTS}/fail-${i}.png` }).catch(() => {});
  for (const one of devices) console.log('at', one.page.url(), '-', await one.page.locator('#notice').textContent({ timeout: 1000 }).catch(() => '?'), '-', await one.page.evaluate(() => [document.body.dataset.busy, document.getElementById('passkey-signin-button')?.disabled]).catch(() => '?'));
  throw new Error('passkey browser checks failed');
} finally { await browser.close(); }
