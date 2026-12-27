import { chromium, request as requests } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHmac, X509Certificate } from 'node:crypto';
import { connect } from 'node:tls';
// An administrator replaces Keybash's own certificate on Installation (ADR
// 0037, part 2). This browser checks certificates as a person's does: it knows
// the first one and the authority's certificate between, and takes no other.
const config = JSON.parse(readFileSync(0, 'utf8')), at = new URL(config.Origin);
assert.equal(at.hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, args: [`--ignore-certificate-errors-spki-list=${config.Known.join(',')}`], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ viewport: { width: 1280, height: 1000 }, reducedMotion: 'reduce', acceptDownloads: true });
const fixture = await requests.newContext({ ignoreHTTPSErrors: true });
const page = await context.newPage(); const errors = [], external = [], refusals = [];
page.on('pageerror', error => errors.push(error.message));
page.on('console', message => { if (/Content.Security.Policy/i.test(message.text())) errors.push(message.text()); });
page.on('requestfailed', failed => { if (failed.url().endsWith('/api/certificate/keep')) refusals.push(failed.failure().errorText); });
context.on('request', asked => { const url = asked.url(); if (/^(https?|wss?):/.test(url) && !url.startsWith(config.Origin + '/')) external.push(url); });
function otp(seed) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(Math.floor(config.Unix / 30)));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function settled() { await page.waitForFunction(() => !document.getElementById('logout')?.disabled && !document.body.hasAttribute('data-busy')); }
async function control(name, data = '') { const answer = await fixture.post(`${config.Origin}/__fixture/${name}`, { headers: { 'X-Fixture-Control': config.Control, 'Content-Type': 'text/plain' }, data }); assert.equal(answer.status(), 200, name); return answer.json(); }
const text = async id => (await page.locator('#' + id).textContent()).trim();
const value = id => page.locator('#' + id).inputValue();
const shown = id => page.locator('#' + id).isVisible();
const day = offset => { const [, date, month, year] = new Date((config.Unix + offset * 86400) * 1000).toUTCString().split(' '); return `${Number(date)} ${month} ${year}`; };
const shot = async (name, whole = true) => { if (config.Screenshots) await page.screenshot({ path: `${config.Screenshots}/${name}.png`, fullPage: whole }); };
const step = async name => { await page.locator(`#certificate-dialog[data-step=${name}]`).waitFor({ state: 'visible' }); };
const said = () => page.locator('#certificate-dialog .dialog-notice').textContent();
// What a browser that comes now is shown, asked past the page.
const served = () => new Promise((done, failed) => { const socket = connect({ host: at.hostname, port: Number(at.port), rejectUnauthorized: false }, () => { const { fingerprint256 } = socket.getPeerCertificate(); socket.destroy(); done('SHA256:' + fingerprint256.replaceAll(':', '').toLowerCase()); }); socket.on('error', failed); });
const print = certificate => 'SHA256:' + new X509Certificate(certificate).fingerprint256.replaceAll(':', '').toLowerCase();
const file = (name, content) => ({ name, mimeType: 'application/octet-stream', buffer: Buffer.from(content) });
const between = Buffer.from(config.Between, 'base64');
let stage = 'setup', began = Date.now();
const times = []; const next = name => { times.push(`${stage} ${((Date.now() - began) / 1000).toFixed(1)} s`); stage = name; began = Date.now(); };
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); const seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(seed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click(); await page.locator('#choose').waitFor({ state: 'visible' }); await settled();
  await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();
  await page.goto(config.Origin + '/installation'); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();
  const first = await served();
  assert.deepEqual([await text('certificate-print'), await text('certificate-source'), await text('certificate-replace'), await shown('certificate-request')], [first, 'The files on its server, in /etc/keybash/tls.', 'Replace', false]);

  next('a request');
  await page.locator('#certificate-replace').click(); await step('give');
  assert.deepEqual([await shown('certificate-way-ask'), await shown('certificate-way-answer'), await shown('certificate-kind'), await shown('certificate-text'), await shown('certificate-key')], [true, false, true, false, false]);
  assert.equal(await text('certificate-host'), '127.0.0.1');
  await shot('replace-ask', false);
  await page.locator('#certificate-submit').click(); await page.locator('#certificate-request').waitFor({ state: 'visible' }); await settled();
  assert(!(await shown('certificate-dialog')), 'the sheet stayed over the request');
  assert.equal(await text('certificate-request-text'), `Made on ${day(0)} for 127.0.0.1, RSA, 3072 bits. Send it to your certificate authority, then put the certificate it answers with in place here.`);
  assert.equal(await text('certificate-replace'), 'Put the answer in place');
  await shot('replace-request');
  const [download] = await Promise.all([page.waitForEvent('download'), page.locator('#certificate-download').click()]);
  assert.equal(download.suggestedFilename(), 'keybash.csr');
  const asked = readFileSync(await download.path(), 'utf8');
  assert.equal(asked.trim(), await text('certificate-request-pem'), 'the file is not the request on the card');
  const answer = await control('sign', asked);

  next('files that are not it');
  await page.locator('#certificate-replace').click(); await step('give');
  assert.deepEqual([await shown('certificate-way-ask'), await shown('certificate-way-answer'), await shown('certificate-text'), await shown('certificate-key')], [false, true, true, false]);
  await page.locator('#certificate-files').setInputFiles([file('keybash.pfx', [0x30, 0x03, 0x02, 0x01, 0x03])]);
  await page.waitForFunction(() => /not PEM text/.test(document.querySelector('#certificate-dialog .dialog-notice').textContent));
  await page.locator('#certificate-text').fill((await control('pair'))[0]); await page.locator('#certificate-submit').click(); await settled();
  assert.equal(await said(), 'Not put in place: it was not made from this request. Ask your authority for the certificate of this one.');
  assert.deepEqual([await page.locator('#certificate-dialog').getAttribute('data-step'), await served()], ['give', first]);

  next('one this browser does not take');
  await page.locator('#certificate-text').fill(answer); await shot('replace-answer', false);
  await page.locator('#certificate-submit').click(); await step('try');
  assert.equal(await served(), print(answer), 'browsers are not shown the new one');
  await page.keyboard.press('Escape'); assert(await shown('certificate-dialog'), 'the sheet went while the certificate was tried');
  await page.waitForFunction(() => /^5\d s left/.test(document.getElementById('certificate-left').textContent));
  await shot('replace-trying', false);
  while (refusals.length < 2) await page.waitForTimeout(100);
  assert(refusals.every(why => /CERT/.test(why)), `the browser failed for another reason: ${refusals}`);
  await control('minute'); await step('undone'); await settled();
  assert.equal(await served(), first, 'the certificate from before is not back');
  assert.match(await text('certificate-try-text'), /^So the certificate from before is back, and nobody was locked out\./);
  await shot('replace-undone', false);
  assert.equal(await text('certificate-print'), first); assert(await shown('certificate-request'), 'the request went with a certificate that did not stay');

  next('the same with the one between');
  if (config.Screenshots) { await page.emulateMedia({ colorScheme: 'dark' }); await shot('replace-dark-undone', false); await page.locator('#certificate-again').click(); await shot('replace-dark-answer', false); await page.locator('#certificate-cancel').click(); await shot('replace-dark-card'); await page.emulateMedia({ colorScheme: 'light' }); await page.locator('#certificate-replace').click(); }
  else await page.locator('#certificate-again').click();
  await step('give');
  assert.equal(await value('certificate-text'), '');
  // A private key among them, or pasted with them, is not needed and stays here.
  const [, stray] = await control('pair');
  await page.locator('#certificate-files').setInputFiles([file('between.cer', between), file('keybash.crt', answer), file('old.key', stray)]);
  await page.waitForFunction(() => document.getElementById('certificate-text').value.split('BEGIN CERTIFICATE').length === 3);
  assert.deepEqual([await said(), await value('certificate-key')], ['3 files: certificate read.', '']);
  await page.locator('#certificate-text').fill(await value('certificate-text') + stray);
  const [sent] = await Promise.all([page.waitForRequest('**/api/certificate/replace'), page.locator('#certificate-submit').click()]);
  assert(!sent.postData().includes('PRIVATE KEY') && sent.postDataJSON().key === '', 'a private key nobody asked for was sent');
  await step('kept'); await settled();
  assert.equal(await text('certificate-try-text'), `This browser took it, and open sessions go on. It ends on ${day(365)}. If your own organization signed it, open Keybash on another device too, to see that it knows the authority.`);
  await shot('replace-kept', false);
  await page.locator('#certificate-done').click();
  assert.deepEqual([await text('certificate-print'), await served(), await text('certificate-issuer'), await text('certificate-source'), await shown('certificate-request'), await text('certificate-replace')],
    [print(answer), print(answer), 'Example Issuing CA', 'This page: an administrator put it in place.', false, 'Replace']);
  await shot('replace-in-place');

  next('a certificate and its key');
  const [own, key] = await control('pair'), [, another] = await control('pair'), pem = `-----BEGIN CERTIFICATE-----\n${config.Between.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  await page.locator('#certificate-replace').click(); await step('give');
  await page.locator('input[name=certificate-way][value=own]').check();
  assert(await shown('certificate-key') && !(await shown('certificate-kind')));
  await page.locator('#certificate-text').fill(own + pem); await page.locator('#certificate-submit').click(); await settled();
  assert.equal(await said(), 'The private key is missing: choose its file, or paste it.');
  await page.locator('#certificate-key').fill(another); await shot('replace-own', false); await page.locator('#certificate-submit').click(); await settled();
  assert.equal(await said(), 'Not put in place: the private key belongs to another certificate.');
  // One file that holds all of it.
  await page.locator('#certificate-key').fill('');
  await page.locator('#certificate-files').setInputFiles([file('keybash.pem', key + own + pem)]);
  await page.waitForFunction(() => document.getElementById('certificate-key').value !== '');
  await page.locator('#certificate-submit').click(); await step('kept'); await settled();
  assert.deepEqual([await value('certificate-key'), await value('certificate-text')], ['', ''], 'the private key stayed on the page');
  await page.locator('#certificate-done').click();
  assert.deepEqual([await text('certificate-print'), await served()], [print(own), print(own)]);
  // A page loaded now comes over it like any other.
  await page.reload(); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();

  next('a request deleted');
  await page.locator('#certificate-replace').click(); await step('give'); await page.locator('#certificate-kind').selectOption('ecdsa');
  await page.locator('#certificate-submit').click(); await page.locator('#certificate-request').waitFor({ state: 'visible' }); await settled();
  await page.locator('#certificate-forget').click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await text('delete-name'), `The request of ${day(0)}`);
  await page.locator('#confirm-delete').click(); await page.locator('#certificate-request').waitFor({ state: 'hidden' }); await settled();
  assert.equal(await text('notice'), 'The request and its private key are deleted.');

  next('one that another administrator tries');
  const [card] = await Promise.all([page.waitForResponse('**/api/certificate').then(got => got.json()), page.reload()]); await settled();
  await page.route('**/api/certificate', route => route.fulfill({ json: { ...card, trying: card.now + 40 }, contentType: 'application/json; charset=utf-8' }));
  await page.reload(); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual([await text('certificate-pill'), await page.locator('#certificate-replace').getAttribute('aria-disabled')], ['Being tried', 'true']);
  await page.locator('#certificate-replace').click({ force: true }); assert(!(await shown('certificate-dialog')), 'a second one could be put in place meanwhile');
  // The card looks again by itself once that minute is over.
  await page.unroute('**/api/certificate');
  let looks = 0;
  await page.route('**/api/certificate', route => route.fulfill({ json: { ...card, trying: looks++ ? 0 : card.now + 1 }, contentType: 'application/json; charset=utf-8' }));
  await page.reload(); await page.waitForFunction(() => document.getElementById('certificate-pill').textContent === 'Being tried'); await settled();
  await page.waitForFunction(() => document.getElementById('certificate-pill').textContent === 'Valid'); await settled();
  assert.equal(await page.locator('#certificate-replace').getAttribute('aria-disabled'), 'false');
  await page.unroute('**/api/certificate');

  next('Activity');
  await page.goto(config.Origin + '/activity'); await page.locator('#activity-list').waitFor({ state: 'visible' }); await settled();
  await page.getByRole('tab', { name: 'Keybash', exact: true }).click(); await settled();
  await page.getByRole('button', { name: 'Certificate', exact: true }).click(); await settled();
  const lines = (await page.locator('#activity-list').innerText()).replace(/\s+/g, ' ');
  for (const words of ['made a request for a new certificate for Keybash itself, with an RSA key', `gave Keybash a new certificate of its own, the answer to its request; it ends on ${day(365)}`,
    'The new certificate for Keybash itself did not stay: the browser it was given in did not take it within a minute, and the one from before is back',
    `gave Keybash a new certificate of its own, with its private key; it ends on ${day(200)}`, 'made a request for a new certificate for Keybash itself, with an ECDSA key', 'deleted the request for a new certificate for Keybash itself, with its private key']) assert(lines.includes(words), `Activity does not say: ${words}\n${lines}`);
  await shot('replace-activity');

  next('a phone');
  await page.setViewportSize({ width: 390, height: 844 }); await page.goto(config.Origin + '/installation'); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();
  await page.locator('#certificate-replace').click(); await step('give'); await shot('replace-phone-ask', false);
  await page.locator('input[name=certificate-way][value=own]').check(); await shot('replace-phone-own', false);
  const fits = () => page.evaluate(() => { const sheet = document.getElementById('certificate-dialog'); return document.documentElement.scrollWidth <= innerWidth && sheet.scrollWidth <= sheet.clientWidth; });
  assert(await fits(), 'the sheet scrolled sideways at 390px');
  await page.locator('input[name=certificate-way][value=ask]').check(); await page.locator('#certificate-submit').click(); await page.locator('#certificate-request').waitFor({ state: 'visible' }); await settled();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the page scrolled sideways at 390px');
  assert(await page.evaluate(() => { const lines = document.getElementById('certificate-request-pem'); return lines.getBoundingClientRect().right <= innerWidth && getComputedStyle(lines).overflowX === 'auto'; }), 'the request runs out of its box at 390px');
  await shot('replace-phone-request');
  await page.locator('#certificate-forget').click(); await page.locator('#confirm-delete').click(); await page.locator('#certificate-request').waitFor({ state: 'hidden' }); await settled();

  next('the end');
  assert.deepEqual(errors, []); assert.deepEqual(external, []);
  console.log(times.join(', ')); console.log('certificate replacement browser checks passed');
} catch (error) {
  await shot('replace-failed', false).catch(() => {});
  console.error(`certificate replacement browser checks failed at ${stage}: ${error.message}`);
  process.exitCode = 1;
} finally {
  await browser.close(); await fixture.dispose();
}
