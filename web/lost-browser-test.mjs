import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// A connection lost without a word, for a terminal, a desktop and Files
// (lost_browser_test.go). The pages' minute passes on a clock the test moves;
// the gateway's passes in real time.
const config = JSON.parse(readFileSync(0, 'utf8'));
for (const address of [config.Origin, config.Gateway]) assert.equal(new URL(address).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, args: ['--disable-3d-apis'], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } });
await context.addCookies([{ name: config.Cookie, value: config.Value, url: config.Origin }]);
const errors = [];
context.on('page', page => page.on('pageerror', error => errors.push(`${error.name}: ${error.message}`)));

// A stand-in for IronRDP: no Windows answers here. It opens the page's socket
// as IronRDP does, sends a well-formed first message, and with the first answer
// is connected and draws a picture. What it is handed is counted, as the gateway's own word is for
// the page alone.
const standIn = `
const field = (tag, body) => { const length = body.length < 128 ? [body.length] : [0x82, body.length >> 8, body.length & 255]; return [tag, ...length, ...body]; };
const bytes = text => [...new TextEncoder().encode(text)];
export default async function init() {}
export function setup() {}
export class DesktopSize { constructor(width, height) { this.width = width; this.height = height; } }
export class Extension {}
export class InputTransaction { addEvent() {} }
export class ClipboardData {}
export const RotationUnit = { Pixel: 0 };
export const DeviceEvent = new Proxy({}, { get: () => () => ({}) });
globalThis.handed = [];
export class SessionBuilder {
  constructor() { return new Proxy(this, { get: (self, name) => name === 'connect' ? () => self.connect() : value => { self[name] = value; } }); }
  connect() {
    const socket = new WebSocket(this.proxyAddress); socket.binaryType = 'arraybuffer';
    let over; const run = new Promise((_, reject) => { over = reject; }); run.catch(() => {});
    socket.onopen = () => socket.send(new Uint8Array(field(0x30, [...field(0xa0, field(2, [0x0d, 0x3e])), ...field(0xa2, field(12, [])), ...field(0xa3, field(12, bytes(this.authToken))), ...field(0xa6, field(4, [3, 0, 0, 7, 2, 0xf0, 0x80]))])));
    socket.addEventListener('close', () => over(new Error('closed')));
    return new Promise((resolve, reject) => {
      socket.addEventListener('close', () => reject(new Error('closed')));
      socket.addEventListener('message', event => { handed.push(typeof event.data); this.renderCanvas.getContext('2d').putImageData(new ImageData(1, 1), 0, 0); resolve({ run: () => run, applyInputs() {}, releaseAllInputs() {}, synchronizeLockKeys() {}, resize() {}, shutdown() { socket.close(); } }); });
    });
  }
}`;
await context.route(config.Origin + '/vendor/ironrdp/ironrdp_web.js', route => route.fulfill({ contentType: 'text/javascript; charset=utf-8', body: standIn }));

const fixture = async action => {
  const answer = await context.request.post(`${config.Gateway}/__fixture/${action}`, { headers: { 'X-Fixture-Control': config.Control } });
  assert(answer.ok(), `${action} was refused`);
  return action === 'endings' ? answer.json() : null;
};
// The network stops, and the pages' clock moves on. What was on its way as it
// stopped still arrives, and is given time to: handled after the clock moved,
// it would count as heard only then, and rightly.
const silence = async ms => { await fixture('hold'); await new Promise(resolve => setTimeout(resolve, 500)); await context.clock.fastForward(ms); };
const quiet = 'No answer from Keybash. The session goes on if it comes back soon.';
const lost = 'The connection to Keybash was lost, so this session ended.';
const pages = {};
const each = check => Promise.all(Object.entries(pages).map(([name, page]) => check(page, name)));
const words = { terminal: '#notice', desktop: '#notice', files: '#message' };
const status = (page, text) => page.locator('#status').filter({ hasText: new RegExp(`^${text}$`) }).waitFor({ timeout: 8000 });
const said = (page, selector, text) => page.waitForFunction(([selector, text]) => document.querySelector(selector).textContent === text, [selector, text], { timeout: 8000 });
const paths = { terminal: `/remote/ssh/${config.Shell}`, desktop: `/remote/rdp/${config.Desk}`, files: `/remote/files/${config.Shell}` };
const type = async (page, text) => { await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.type(text); await page.waitForFunction(text => document.querySelector('.xterm-rows')?.textContent.includes(text), text, { timeout: 8000 }); };
let stage = 'open';
try {
  await context.clock.install();
  for (const [name, path] of Object.entries(paths)) { pages[name] = await context.newPage(); await pages[name].goto(config.Origin + path); await status(pages[name], 'Connected'); }
  await type(pages.terminal, 'before-the-break');

  // The gateway's word comes at least every five seconds, and the pages show
  // nothing of it.
  stage = 'an ordinary quiet session';
  await new Promise(resolve => setTimeout(resolve, 6500));
  await each(async (page, name) => { await status(page, 'Connected'); assert.equal(await page.locator(words[name]).textContent(), '', `${name} said something`); });
  assert.deepEqual(await pages.desktop.evaluate(() => handed), ['object'], 'the gateway\'s word reached IronRDP');

  stage = 'no answer';
  await silence(16_000);
  await each(async (page, name) => {
    await status(page, 'No answer'); await said(page, words[name], quiet);
    assert(await page.locator('#status').evaluate(el => el.classList.contains('waiting') && el.checkVisibility()), `${name} does not show that it waits`);
    assert(await page.locator('#disconnect').isEnabled(), `${name} cannot be left`);
    // The light on a session's bar waits too: green would say that all is well.
    if (name !== 'files') await page.waitForFunction(() => {
      const mark = document.querySelector('.session-kind'), probe = document.createElement('i');
      probe.style.color = 'var(--term-weak)'; mark.append(probe); const weak = getComputedStyle(probe).color; probe.remove();
      return getComputedStyle(mark, '::before').backgroundColor === weak;
    }, null, { timeout: 4000 });
  });
  if (process.env.KEYBASH_LOST_SHOTS) await each((page, name) => page.screenshot({ path: `${process.env.KEYBASH_LOST_SHOTS}/${name}-quiet.png` }));

  stage = 'it comes back';
  await fixture('release');
  await each(async (page, name) => { await status(page, 'Connected'); await said(page, words[name], 'The connection is back.'); assert.equal(await page.locator('#status').evaluate(el => el.classList.contains('waiting')), false); });
  await type(pages.terminal, 'after-the-break');
  await pages.files.locator('#refresh').click(); await pages.files.waitForFunction(() => !('busy' in document.body.dataset), null, { timeout: 8000 });
  assert.equal(await pages.files.locator('#message').textContent(), 'The connection is back.', 'the folder was not listed again');
  assert.deepEqual(await fixture('endings'), [], 'a short break ended a session');

  // The pages give up on their own clock; the gateway, which hears nothing of
  // it, on its own.
  stage = 'lost';
  const since = Date.now(); await silence(61_000);
  await each(async (page, name) => {
    await said(page, '#notice', lost);
    assert.deepEqual(await page.evaluate(() => { const o = document.querySelector('.opening'); return [o.dataset.state, 'lost' in o.dataset, o.checkVisibility()]; }), ['closed', true, true], `${name} is drawn otherwise`);
    assert(await page.locator('#reconnect').isVisible(), `${name} offers no way on`);
    // Red is where the trouble is: our own stop, at home. The server sleeps.
    await page.waitForFunction(() => !('lit' in document.querySelector('.opening').dataset));
    // The colours change over half a second, so the last look counts.
    const colours = () => page.evaluate(() => {
      const screen = document.querySelector('.opening'), css = getComputedStyle(screen);
      const colour = value => { const probe = document.createElement('i'); probe.style.color = value; screen.append(probe); const seen = getComputedStyle(probe).color; probe.remove(); return seen; };
      return [css.getPropertyValue('--tool') === css.getPropertyValue('--insecure'), css.getPropertyValue('--made').trim(), getComputedStyle(document.querySelector('.opening-stop')).stroke === colour('var(--insecure)'), getComputedStyle(document.querySelector('.rack-live:last-of-type')).stroke === colour('var(--goal-live)')];
    });
    const drawn = [true, '0', true, true];
    for (let i = 0; i < 20 && String(await colours()) !== String(drawn); i++) await new Promise(resolve => setTimeout(resolve, 100));
    assert.deepEqual(await colours(), drawn, `${name}: red is not where the trouble is`);
  });
  assert.equal(await pages.terminal.locator('#terminal').evaluate(el => el.childElementCount), 0, 'the terminal\'s text stayed');
  assert.deepEqual(await pages.desktop.evaluate(() => { const c = document.getElementById('screen-canvas'); return [c.width, c.height]; }), [0, 0], 'the desktop\'s picture stayed');
  assert.equal(await pages.desktop.evaluate(() => document.activeElement.id), '', 'the ended desktop still has the keyboard');
  assert.equal(await pages.files.locator('.files-card').evaluate(el => el.inert), true, 'the folder still answers');
  if (process.env.KEYBASH_LOST_SHOTS) { await new Promise(resolve => setTimeout(resolve, 1500)); await each((page, name) => page.screenshot({ path: `${process.env.KEYBASH_LOST_SHOTS}/${name}-lost.png` })); }

  stage = 'the gateway notices by itself';
  let endings = [];
  while ((endings = await fixture('endings')).length < 3 && Date.now() - since < 75_000) await new Promise(resolve => setTimeout(resolve, 500));
  assert.deepEqual(endings, ['connection-lost', 'connection-lost', 'connection-lost']);
  assert(Date.now() - since >= 50_000, 'the gateway gave up early');

  // The network is back, and so are the ways in.
  stage = 'connect again';
  await fixture('release');
  await each(async page => { await page.locator('#reconnect').click(); await status(page, 'Connected'); });

  stage = 'cut off';
  await fixture('cut');
  await each(async page => { await said(page, '#notice', lost); assert.equal(await page.locator('.opening').getAttribute('data-state'), 'closed'); });

  // An ending the gateway knows of is not a lost connection.
  stage = 'an ordinary end';
  await each(async page => { await page.locator('#reconnect').click(); await status(page, 'Connected'); });
  await pages.terminal.locator('.xterm-helper-textarea').focus(); await pages.terminal.keyboard.press('Control+d');
  await said(pages.terminal, '#notice', 'Session closed.');
  await pages.files.locator('#disconnect').click(); await pages.files.locator('#notice').filter({ hasText: /^You disconnected\.$/ }).waitFor();
  await pages.desktop.locator('#disconnect').click(); await said(pages.desktop, '#notice', 'Session ended.');
  await each(async (page, name) => assert.deepEqual(await page.evaluate(() => { const o = document.querySelector('.opening'); return [o.dataset.state, 'lost' in o.dataset]; }), ['closed', false], `${name} is drawn as lost`));

  stage = 'in Activity';
  const activity = await context.newPage();
  await activity.goto(config.Origin + '/activity'); await activity.locator('.activity-entry').first().waitFor();
  const lines = await activity.locator('.activity-sentence').allTextContents();
  assert.equal(lines.filter(line => line.endsWith(': the connection to their browser was lost')).length, 3, lines.join('\n'));

  assert.deepEqual(errors, []);
  console.log('Lost connection browser: no answer, back, lost, the gateway by itself, cut off, ordinary ends and Activity passed');
} catch (error) {
  console.log('Lost connection stage:', stage, error.message?.split('\n').slice(0, 12).join('\n'), errors);
  for (const [name, page] of Object.entries(pages)) console.log(name, await page.evaluate(() => [document.getElementById('status')?.textContent, document.getElementById('notice')?.textContent, document.getElementById('message')?.textContent, globalThis.handed]).catch(() => 'gone'));
  throw new Error('lost connection browser checks failed');
} finally { await context.close(); await browser.close(); }
