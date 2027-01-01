import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { keepsOnlyItsKey, signedIn } from './page-key-check.mjs';
import { readFileSync } from 'node:fs';
import { checkBarFits } from './bar-fit-check.mjs';
import { FakeWindows, cat, plain, repeated, resetGraphics, createSurface, mapSurface, deleteContext, startFrame, endFrame, progressive, video } from './fake-windows.mjs';

// The desktop page on IronRDP against a test proxy (desktop_browser_test.go).
const config = JSON.parse(readFileSync(0, 'utf8'));
const origin = new URL(config.Origin);
assert.equal(origin.protocol, 'https:'); assert.equal(origin.hostname, '127.0.0.1');
assert.match(config.Record, /^[a-f0-9]{32}$/);
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } });
await signedIn(context, config);
await context.addInitScript(() => {
  globalThis.clipboardCalls = 0;
  Object.defineProperty(navigator, 'clipboard', { value: { readText() { clipboardCalls++; throw new Error('disabled'); }, writeText() { clipboardCalls++; throw new Error('disabled'); } } });
  globalThis.policyViolations = [];
  document.addEventListener('securitypolicyviolation', event => { if (!event.blockedURI.endsWith('/favicon.ico')) policyViolations.push(event.violatedDirective); });
});
const page = await context.newPage();
const errors = [], outbound = [], addresses = [], sockets = [];
page.on('pageerror', error => errors.push(error.name + ': ' + error.message));
page.on('request', r => {
  const url = r.url();
  if (!url.startsWith(config.Origin + '/') && !url.startsWith('blob:' + config.Origin + '/')) outbound.push('external request');
  if (url.includes('?') || url.includes('#')) addresses.push(url);
});
page.on('websocket', socket => sockets.push(socket.url()));
const desktop = `${config.Origin}/remote/rdp/${config.Record}`;
const notice = async words => {
  await page.locator('#notice').filter({ hasText: words }).waitFor({ timeout: 30000 });
  assert.equal(await page.locator('#status').textContent(), 'Session ended');
  assert.equal(await page.locator('#reconnect').isVisible(), true);
  // Nothing of the remote screen stays: an unused canvas is 300 by 150.
  assert.deepEqual(await page.evaluate(() => { const c = document.getElementById('screen-canvas'); return [c.width, c.height]; }), [0, 0]);
};
let stage = 'open';
try {
  // 0. A slow network: the desktop's module alone takes longer than the 20
  //    seconds a server has to answer. The page waits for it behind the opening
  //    screen, and asks for nothing that would run out meanwhile. A module that
  //    never comes says so. No session was asked for, so none was used up.
  stage = 'a slow network';
  //    It has a context of its own, as a test's clock is the whole context's.
  const apart = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } }); await signedIn(apart, config);
  const slow = await apart.newPage(); const asked = [], opened0 = []; slow.on('pageerror', error => errors.push(error.name + ': ' + error.message));
  slow.on('request', r => { if (r.url().endsWith('/api/remote/open')) asked.push(r.url()); }); slow.on('websocket', socket => opened0.push(socket.url()));
  let drop; const dropped = new Promise(resolve => { drop = resolve; });
  await slow.route(config.Origin + '/vendor/ironrdp/ironrdp_web_bg.wasm', async route => { await dropped; await route.abort(); });
  await slow.clock.install(); await slow.goto(desktop);
  await slow.waitForFunction(() => document.querySelector('.opening').dataset.made === '2');
  await slow.clock.fastForward(60_000); await slow.waitForTimeout(300);
  assert.deepEqual(await slow.evaluate(() => [document.getElementById('status').textContent, document.getElementById('notice').textContent, document.querySelector('.opening').dataset.state, document.querySelector('.opening').checkVisibility()]), ['Connecting', '', undefined, true], 'the page gave up while its module was on the way');
  assert.deepEqual([asked, opened0], [[], []], 'a proof was taken before the module came');
  drop(); await slow.locator('#notice').filter({ hasText: 'The desktop could not be opened. Connect again to try once more.' }).waitFor();
  assert.deepEqual(await slow.evaluate(() => { const o = document.querySelector('.opening'); return [o.dataset.state, getComputedStyle(o).getPropertyValue('--made').trim()]; }), ['failed', '0'], 'a page that never came is drawn as the server’s trouble'); assert.deepEqual(asked, []);
  await apart.close(); stage = 'open';

  // The module stops in the middle of an open desktop, at the most memory it
  // may have. IronRDP says nothing then, and the page ends the desktop by
  // itself: when the browser tells it of the fault, and else when the gateway
  // closes the socket, whose word it still gives. No picture stays.
  // And a desktop that Windows ends right after its first picture was shown:
  // it is over, and is not opened again as one that never drew.
  // And a browser whose video decoder stands still: the desktop waits for it,
  // and after twenty seconds it is closed with words of its own.
  for (const told of [true, false, 'ended', 'stuck']) {
    stage = told === 'stuck' ? 'a decoder that stands still' : told === 'ended' ? 'an end right after the first picture' : told ? 'a module that stops' : 'a module that stops unheard';
    const alone = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } }); await signedIn(alone, config);
    await alone.addInitScript(told => {
      const start = WebAssembly.instantiateStreaming;
      WebAssembly.instantiateStreaming = async (...args) => { const made = await start.apply(WebAssembly, args); globalThis.moduleMemory = made.instance.exports.memory; return made; };
      if (!told) for (const type of ['error', 'unhandledrejection']) window.addEventListener(type, event => event.stopImmediatePropagation());
    }, told);
    const still = await alone.newPage(), faults = []; still.on('pageerror', error => faults.push(error.name));
    let windows = null, socket = null; const closed = [];
    // Windows is played here, so no place of the person's is taken at the gateway.
    await still.route(config.Origin + '/api/remote/open', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ lease: 'a'.repeat(43) }) }));
    await still.routeWebSocket(config.Origin.replace('https:', 'wss:') + '/api/remote/desktop', ws => {
      socket = ws; windows = new FakeWindows(bytes => ws.send(Buffer.from(bytes)));
      ws.onMessage(data => { if (typeof data !== 'string') windows.read(new Uint8Array(data)); });
      ws.onClose(code => closed.push(code));
    });
    if (told === 'stuck') {
      await still.clock.install();
      await still.addInitScript(() => { globalThis.VideoDecoder = class { static async isConfigSupported() { return { supported: true }; } state = 'configured'; configure() {} decode() {} flush() { return new Promise(() => {}); } close() { this.state = 'closed'; } }; });
    }
    await still.goto(desktop); await still.locator('#status').filter({ hasText: 'Connected' }).waitFor();
    await windows.graphics();
    windows.send(7, plain(cat(resetGraphics(1280, 800), createSurface(1, 1280, 800), mapSurface(1), startFrame(1), progressive(1, 1280, 800), endFrame(1))));
    await still.waitForFunction(() => document.querySelector('.opening').hidden || !document.querySelector('.opening').checkVisibility());
    assert.deepEqual(await still.evaluate(() => { const c = document.getElementById('screen-canvas'); return [c.width, c.height, document.getElementById('status').textContent]; }), [1280, 800, 'Connected']);
    if (told === 'ended') {
      await socket.close({ code: 4008, reason: 'remote-ended' });
      await still.locator('#status').filter({ hasText: /Session ended|Opening again/ }).waitFor({ timeout: 10000 });
      assert.deepEqual([await still.locator('#status').textContent(), (await still.locator('#notice').textContent()).split(':')[0], new URL(still.url()).hash], ['Session ended', 'The remote computer ended the session', '']);
      await alone.close(); continue;
    }
    if (told === 'stuck') {
      for (let n = 2; n < 24; n++) windows.send(7, plain(cat(startFrame(n), video(1, 1280, 800), endFrame(n))));
      await still.waitForTimeout(7000);
      assert.equal(await still.locator('#status').textContent(), 'Connected', 'the desktop did not wait for the decoder');
      await still.clock.fastForward(20_000);
      await still.locator('#status').filter({ hasText: 'Session ended' }).waitFor({ timeout: 10000 });
      assert.equal(await still.locator('#notice').textContent(), 'This browser stopped drawing the desktop, so it was closed. Open it again.');
      assert.deepEqual([closed.length, faults], [1, []]);
      await alone.close(); continue;
    }
    // A page can ask for its module's whole memory; the next large message then finds none.
    await still.evaluate(() => { const pages = 768 * 16; moduleMemory.grow(pages - moduleMemory.buffer.byteLength / 65536); });
    windows.send(7, repeated(deleteContext(1, 1), 14 * 4_000_000));
    if (!told) {
      await still.waitForTimeout(1500);
      assert.equal(await still.locator('#status').textContent(), 'Connected', 'the page was told after all');
      await socket.close({ code: 4001, reason: 'idle' });
    }
    await still.locator('#status').filter({ hasText: 'Session ended' }).waitFor({ timeout: 10000 });
    assert.equal(await still.locator('#notice').textContent(), told ? 'The desktop stopped answering, so it was closed.' : 'Keybash signed you out after 15 minutes without use, so this session ended. Sign in again to reconnect.');
    assert.deepEqual(await still.evaluate(() => { const c = document.getElementById('screen-canvas'); return [c.width, c.height]; }), [0, 0], 'the last picture stayed');
    if (told) assert.equal(closed.length, 1, 'the socket stayed open');
    assert.deepEqual(faults, ['RuntimeError']);
    await alone.close();
  }
  stage = 'open';

  // 1. Windows refuses the stored password: the gateway's close says so.
  await page.goto(desktop);
  stage = 'the gateway\'s ending';
  await notice('The server did not accept the account’s name or password. Your administrator can check it on the server’s page.');
  assert.deepEqual(sockets, [config.Origin.replace('https:', 'wss:') + '/api/remote/desktop']);
  // The way broke at the server, and the drawing says so over the reason.
  assert.deepEqual(await page.evaluate(() => [document.querySelector('.opening').dataset.state, document.querySelector('.opening').dataset.made, document.querySelector('.opening-word').getBoundingClientRect().bottom < document.getElementById('notice').getBoundingClientRect().top]), ['failed', '3', true]);
  // The module crosses compressed, and is whole: a third of its size.
  const [crossed, whole] = await page.evaluate(() => { const e = performance.getEntriesByType('resource').find(entry => entry.name.endsWith('/vendor/ironrdp/ironrdp_web_bg.wasm')); return [e.encodedBodySize, e.decodedBodySize]; });
  assert.ok(whole > 5_000_000 && crossed > 0 && crossed < whole / 2, `the module crossed as ${crossed} of ${whole} bytes`);

  // 2. A desktop that never answers: the page says so after 20 seconds.
  //    Meanwhile its bar counts down to an end set four and a half minutes
  //    away (ADR 0016, 2026-12-03): it says so once, the tab's title starts
  //    with what is left, and both go when the session ends.
  stage = 'the start limit';
  // Its first answer has no Date: with no gateway time it shows no clock,
  // though the same read names the tab. The next answer has one.
  let matched = 0, dated = false;
  await page.route(config.Origin + '/api/access', async route => {
    const response = await route.fetch(), rows = await response.json(), headers = { ...response.headers() }, until = Math.floor(Date.parse(headers.date) / 1000) + 270;
    for (const row of rows) if (row.account === config.Record) { row.until = until; matched++; }
    if (!dated) delete headers.date;
    dated = true;
    await route.fulfill({ response, headers, body: JSON.stringify(rows) });
  });
  const opened = Date.now();
  await page.locator('#reconnect').click();
  await page.locator('#status').filter({ hasText: 'Connecting' }).waitFor();
  const ends = page.locator('#session-ends');
  await page.waitForFunction(() => document.title === 'Desk · Keybash');
  assert(await ends.isHidden(), 'a clock without the gateway’s time');
  assert.equal(await page.locator('#notice').textContent(), '', 'words without the gateway’s time');
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await page.locator('#notice').filter({ hasText: /^Your access to this server ends in 5 minutes, at \d{2}:\d{2}\. Save your work\.$/ }).waitFor();
  assert.equal(matched, 2, 'the account was not in each list once');
  assert.equal(await ends.getAttribute('data-phase'), 'soon');
  assert.equal(await ends.locator('.session-ends-text').textContent(), 'Ends in 5 min');
  assert.equal(await ends.locator('.session-ends-short').textContent(), '5 min');
  assert.equal(await page.title(), '5 min left · Desk · Keybash');
  await notice('The desktop did not start within 20 seconds. Connect again to try once more.');
  assert.ok(Date.now() - opened >= 19000, 'the page gave up early');
  await page.waitForFunction(() => document.getElementById('session-ends').hidden && document.title === 'Desk · Keybash', null, { timeout: 3000 });
  await page.unroute(config.Origin + '/api/access');

  //    A server that is off is told as that; the proxy never starts.
  stage = 'a server that is off';
  await page.locator('#reconnect').click();
  await notice('The server could not be reached, or it refused the connection.');
  assert.equal(await page.locator('.opening').getAttribute('data-state'), 'failed');

  // 3. The server now shows another certificate: nothing starts, and the page says why.
  stage = 'a changed server';
  assert.equal((await page.request.post(config.Origin + '/__fixture/server-changed', { headers: { 'X-Fixture-Control': config.Control } })).status(), 204);
  await page.locator('#reconnect').click();
  await notice('This server now shows a different certificate, so Keybash did not connect and sent it no password.');

  // 4. The bar keeps one line at every width, whatever it says.
  stage = 'the bar at every width';
  await checkBarFits(page, 'Desktop', 'Waiting for Windows', 'connected waiting');
  // The Screen menu offers the window's own size, then the fixed ones from the smallest up.
  const sizes = await page.locator('#screen-menu [data-size]').evaluateAll(items => items.map(item => item.dataset.size));
  assert.equal(sizes[0], 'fit');
  assert.deepEqual(sizes.slice(1), ['1024x768', '1280x720', '1600x900', '1920x1080']);

  // 5. The end over the drawing. A desktop that was open closes calmly, and so
  //    does one the person ends before its first picture: only one that could
  //    not open is red. No desktop draws here, so the page's own opening
  //    screen is told of each end.
  stage = 'the end';
  const ends3 = await context.newPage();
  await ends3.route(config.Origin + '/vendor/ironrdp/ironrdp_web_bg.wasm', () => {});
  for (const [shown, asked, state] of [[true, false, 'closed'], [false, true, 'closed'], [false, false, 'failed']]) {
    await ends3.goto(desktop); await ends3.waitForFunction(() => document.querySelector('.opening').dataset.made === '2');
    assert.deepEqual(await ends3.evaluate(async ([shown, asked]) => {
      const { opening } = await import('/opening.mjs'), screen = document.querySelector('.opening');
      if (shown) { opening.ready(); await new Promise(resolve => setTimeout(resolve, 100)); }
      opening.ended({ asked }); await new Promise(resolve => setTimeout(resolve, 400)); opening.ended();
      return [screen.dataset.state, screen.hidden, getComputedStyle(screen).opacity];
    }, [shown, asked]), [state, false, '1'], `shown ${shown}, asked ${asked}`);
  }
  await ends3.close();

  stage = 'what the page touched';
  assert.equal(sockets.length, 4);
  assert.ok(sockets.every(url => url === config.Origin.replace('https:', 'wss:') + '/api/remote/desktop'), 'a socket went elsewhere');
  assert.equal(await page.evaluate(() => clipboardCalls), 0, 'the clipboard was touched unasked');
  assert.deepEqual(await page.evaluate(() => policyViolations), []);
  await keepsOnlyItsKey(page);
  assert.deepEqual(errors, []); assert.deepEqual(outbound, []); assert.deepEqual(addresses, []);
  console.log('Desktop page browser: module, proof, endings, start limit and changed server passed');
} catch (error) {
  console.log('Desktop page stage:', stage, error.code === 'ERR_ASSERTION' ? error.message : error.name, errors);
  if (process.env.KEYBASH_DESKTOP_PAGE_SCREENSHOT) await page.screenshot({ path: process.env.KEYBASH_DESKTOP_PAGE_SCREENSHOT });
  throw new Error('desktop page browser checks failed');
} finally {
  await context.close(); await browser.close();
}
