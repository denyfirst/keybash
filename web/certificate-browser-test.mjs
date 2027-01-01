import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
// Keybash's own certificate (ADR 0037) as administrators see it: the notice on
// Your servers, the mark on the menu, the card on Installation, and Activity,
// while the files on the server change under the open page.
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1000 }, reducedMotion: 'reduce' });
const page = await context.newPage(); const errors = [], external = [];
page.on('pageerror', error => errors.push(error.message));
// Firefox asks every page for an icon, which these pages do not have.
page.on('console', message => { if (/Content.Security.Policy/i.test(message.text()) && !message.text().includes('/favicon.ico')) errors.push(message.text()); });
context.on('request', request => { const url = request.url(); if (/^(https?|wss?):/.test(url) && !url.startsWith(config.Origin + '/')) external.push(url); });
function otp(seed) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  // The gateway made one look, a minute on, before the page was opened.
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(Math.floor((config.Unix + 61) / 30)));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function settled() { await page.waitForFunction(() => !document.body.hasAttribute('data-busy')); }
async function put(pair) { assert.equal((await page.request.post(config.Origin + '/__fixture/' + pair, { headers: { 'X-Fixture-Control': config.Control } })).status(), 204, pair); }
const text = async id => (await page.locator('#' + id).textContent()).trim();
const shown = id => page.locator('#' + id).isVisible();
const day = offset => { const [, date, month, year] = new Date((config.Unix + offset * 86400) * 1000).toUTCString().split(' '); return `${Number(date)} ${month} ${year}`; };
const shot = async name => { if (config.Screenshots) await page.screenshot({ path: `${config.Screenshots}/${name}.png`, fullPage: true }); };
async function installation() { await page.goto(config.Origin + '/installation'); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled(); }
// How far today's mark stands along the line, as drawn.
const along = () => page.locator('.life-line').evaluate(line => { const mark = getComputedStyle(line, '::after'); return parseFloat(mark.left) / line.getBoundingClientRect().width; });
let stage = 'setup';
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); const seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(seed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click();
  await page.locator('#choose').waitFor({ state: 'visible' }); await settled();
  assert(!(await shown('certificate-notice')), 'the notice showed beside the first question');
  await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();

  stage = 'ended';
  assert.equal(await text('certificate-notice-text'), `Keybash’s own certificate ended on ${day(-2)}. Browsers warn, or do not open Keybash, until it is replaced.`);
  assert.deepEqual([new URL(page.url()).pathname, await shown('certificate-notice'), await shown('rail-certificate')], ['/', true, true], 'nobody is told that the certificate ended');
  await shot('certificate-notice');
  await page.locator('#certificate-notice a').click(); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();
  assert(!(await shown('certificate-notice')), 'the notice stayed above the card it leads to');
  assert.deepEqual([await text('certificate-pill'), await text('certificate-from'), await text('certificate-until'), await text('certificate-issuer')], ['Ended', day(-90), day(-2), 'Example CA']);
  assert.match(await text('certificate-alone'), /^Keybash was given only the certificate itself\./); assert(await shown('certificate-alone'), 'nobody is told that the one above was not given');
  assert.match(await text('certificate-print'), /^SHA256:[0-9a-f]{64}$/);
  assert(await along() > 0.9 && !(await shown('certificate-refused')), 'an ended certificate is not drawn at its end');
  await shot('certificate-ended');

  stage = 'files not taken';
  const before = await text('certificate-print');
  await put('other-name'); await installation();
  assert.equal(await text('certificate-refused'), 'The new files on the server were not taken: it does not name the address people open Keybash at. Keybash goes on with the certificate it has until it restarts.');
  assert(await shown('certificate-refused'), 'why the files were not taken is not shown');
  assert.equal(await text('certificate-print'), before, 'the card shows a certificate that is not in use');

  stage = 'soon';
  await put('soon'); await installation();
  assert.deepEqual([await text('certificate-pill'), await text('certificate-until'), await shown('certificate-refused')], ['Ends in 20 days', day(20), false]);
  const soon = await along(); assert(Math.abs(soon - 70 / 90) < 0.02, `today stands at ${soon}`);
  await shot('certificate-soon');
  await page.locator('.rail-item[data-page=access]').click(); await settled();
  assert.equal(await text('certificate-notice-text'), `Keybash’s own certificate ends on ${day(20)}. Replace it before then, or browsers will not open Keybash.`);

  stage = 'fine';
  // With the page open all along, as somebody who replaces it would see it.
  await put('good'); await page.locator('.rail-item[data-page=installation]').click(); await page.locator('#install-certificate').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual([await text('certificate-pill'), await text('certificate-state')], ['Valid', `Browsers check it before they open 127.0.0.1. It ends on ${day(60)}, in 60 days.`]);
  assert(!(await shown('rail-certificate')), 'the mark stayed after the certificate was replaced');
  assert(Math.abs(await along() - 30 / 90) < 0.02);
  await shot('certificate-valid');

  stage = 'not valid yet, and signed by itself';
  await page.route('**/api/certificate', async route => { const answer = await route.fetch(); await route.fulfill({ response: answer, json: { ...await answer.json(), state: 'not-yet', notice: 'not-yet', from: config.Unix + 5 * 86400, self: true, alone: false } }); });
  await installation();
  assert.deepEqual([await text('certificate-pill'), await text('certificate-issuer')], ['Not valid yet', 'Itself: each device has to be told to trust it.']);
  assert(!(await shown('certificate-alone')), 'a certificate nobody else signed is told as alone');
  assert(await along() < 0.1 && await shown('rail-certificate'));
  await page.unroute('**/api/certificate');

  stage = 'an answer that is not one';
  await page.route('**/api/certificate', async route => { const answer = await route.fetch(); await route.fulfill({ response: answer, json: { ...await answer.json(), refused: 'something new' } }); });
  await page.goto(config.Origin + '/installation'); await page.locator('#notice').waitFor({ state: 'visible' }); await settled();
  assert(!(await shown('install-certificate')), 'the card was drawn from an answer the page does not know');
  await page.unroute('**/api/certificate');

  stage = 'Activity';
  await page.goto(config.Origin + '/activity'); await page.locator('#activity-list').waitFor({ state: 'visible' }); await settled();
  await page.getByRole('tab', { name: 'Keybash', exact: true }).click(); await settled();
  await page.getByRole('button', { name: 'Certificate', exact: true }).click(); await settled();
  const said = (await page.locator('#activity-list').innerText()).replace(/\s+/g, ' ');
  for (const words of [`Keybash’s own certificate ended on ${day(-2)}: browsers do not open Keybash until it is replaced`, 'A new certificate for Keybash itself was not taken: it does not name the address people open Keybash at',
    `Keybash’s own certificate ends on ${day(20)}: replace it before then`, `Keybash took a new certificate of its own from the server’s files; it ends on ${day(60)}`]) assert(said.includes(words), `Activity does not say: ${words}\n${said}`);
  await shot('certificate-activity');

  stage = 'a phone';
  await page.setViewportSize({ width: 390, height: 844 }); await put('soon'); await installation();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the page scrolled sideways at 390px');
  await shot('certificate-phone');

  stage = 'the end';
  assert.deepEqual(errors, []); assert.deepEqual(external, []);
  console.log('certificate browser checks passed');
} catch (error) {
  console.error(`certificate browser checks failed at ${stage}: ${error.message}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
