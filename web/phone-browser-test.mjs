import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// The terminal under a finger: a phone's screen, touches from the browser's own
// input, and its keyboard's words through the browser's own composition. The
// keyboard itself is not there to be opened, so what it leaves in sight is
// told to the page in its place.
const config = JSON.parse(readFileSync(0, 'utf8'));
const url = new URL(config.Origin);
assert.equal(url.protocol, 'https:');
assert.equal(url.hostname, '127.0.0.1');
if (typeof config.Code !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(config.Code)) throw new Error('invalid lab input');
// WebGL off: these steps read the text the page draws.
const browser = await chromium.launch({ headless: true, args: ['--disable-3d-apis'], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 390, height: 700 }, deviceScaleFactor: 3, hasTouch: true, isMobile: true });
await context.addInitScript(() => {
  // Never the workstation's own clipboard.
  globalThis.labClipboard = '';
  Object.defineProperty(navigator, 'clipboard', { value: { async readText() { return labClipboard; }, async writeText() { throw new Error('nothing is copied here'); } } });
  // Every byte the page sends as input, in order.
  globalThis.labSent = [];
  const send = WebSocket.prototype.send;
  WebSocket.prototype.send = function (data) { if (data instanceof Uint8Array) labSent.push(...data); globalThis.labSocket = this; return send.call(this, data); };
  // What is in sight of the page: all of it, until a step says otherwise.
  const seen = new EventTarget();
  let left = null;
  Object.defineProperties(seen, { height: { get: () => left?.height ?? innerHeight }, offsetTop: { get: () => left?.top ?? 0 }, scale: { get: () => left?.scale ?? 1 } });
  Object.defineProperty(globalThis, 'visualViewport', { value: seen });
  globalThis.labLeft = value => { left = value; seen.dispatchEvent(new Event('resize')); };
});
const page = await context.newPage(), devtools = await context.newCDPSession(page);
const outbound = [], errors = [];
page.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) outbound.push('unexpected origin'); });
page.on('pageerror', error => errors.push(error.name + ': ' + error.message));
let stage = 'open';
const row = page.locator('.keys'), key = name => page.locator(`.keys [data-key=${name}]`);
const text = () => page.locator('.xterm-rows').innerText();
const visible = words => page.locator('.xterm-rows').filter({ hasText: words }).waitFor({ timeout: 10000 });
const typing = () => page.evaluate(() => document.activeElement?.classList.contains('xterm-helper-textarea') ?? false);
const lit = async () => (await key('ctrl').getAttribute('aria-pressed')) === 'true';
// What one step sent, and nothing after it.
const sent = async (step, want, what) => {
  await page.evaluate(() => { labSent.length = 0; });
  await step();
  await page.waitForFunction(least => labSent.length >= least, want.length, { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(120);
  assert.equal(JSON.stringify(await page.evaluate(() => String.fromCharCode(...labSent))), JSON.stringify(want), what);
};
// A finger, from the browser's own input.
const touch = (type, x, y) => devtools.send('Input.dispatchTouchEvent', { type, touchPoints: type === 'touchEnd' ? [] : [{ x, y }] });
const middle = async locator => { const box = await locator.boundingBox(); return [box.x + box.width / 2, box.y + box.height / 2]; };
const swipe = async rows => {
  const box = await page.locator('.xterm-screen').boundingBox(), height = box.height / await page.locator('.xterm-rows > div').count();
  const x = box.x + 120, from = box.y + box.height / 2 - rows * height / 2;
  await touch('touchStart', x, from);
  for (let i = 1; i <= 10; i++) await touch('touchMove', x, from + (rows * height + Math.sign(rows)) * i / 10);
  await touch('touchEnd');
  // The browser drops a tap that follows a swipe within a tenth of a second.
  await page.waitForTimeout(250);
};
// A word a phone's keyboard keeps to itself until it is finished.
const unfinished = word => devtools.send('Input.imeSetComposition', { text: word, selectionStart: word.length, selectionEnd: word.length });
// The echo of the lab without a shell is what its server prints.
const printed = value => page.evaluate(value => labSocket.send(new TextEncoder().encode(value)), value);
const command = async line => { await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.insertText(line); await page.keyboard.press('Enter'); };
try {
  await page.goto(config.Origin);
  assert.equal(await row.isVisible(), false, 'the keys show before there is a session');
  await page.locator('#code').fill(config.Code);
  await page.getByRole('button', { name: 'Open session' }).tap();
  await page.locator('#status').filter({ hasText: /^Connected$/ }).waitFor({ state: 'attached' });
  await row.waitFor();
  if (config.Mode === 'linux') await visible('keybash-lab>');

  stage = 'the row, from the narrowest phone to one on its side';
  for (const [width, height] of [[320, 560], [360, 640], [390, 700], [430, 900], [844, 390]]) {
    await page.setViewportSize({ width, height }); await page.waitForTimeout(200);
    const at = await page.evaluate(() => {
      const box = element => { const { left, top, right, bottom } = element.getBoundingClientRect(); return { left, top, right, bottom }; };
      return { row: box(document.querySelector('.keys')), terminal: box(document.getElementById('terminal')), wide: document.documentElement.scrollWidth,
        keys: [...document.querySelectorAll('.keys button')].map(button => ({ ...box(button), name: button.getAttribute('aria-label') ?? button.textContent, inner: box(button.firstElementChild) })) };
    });
    assert.deepEqual(at.keys.map(one => one.name), ['Esc', 'Tab', 'Ctrl', 'Left arrow', 'Up arrow', 'Down arrow', 'Right arrow']);
    assert.equal(at.wide, width, `${width} px: the page is wider than the phone`);
    assert(Math.abs(at.row.bottom - height) < 0.5 && at.terminal.bottom <= at.row.top + 0.5, `${width} px: the row is not under the terminal, at the bottom`);
    let before = 0;
    for (const one of at.keys) {
      assert(one.bottom - one.top >= 43.9 && one.right - one.left >= 38, `${width} px: ${one.name} is smaller than a finger`);
      assert(one.left >= before - 0.5 && one.right <= width, `${width} px: ${one.name} lies over another or leaves the page`);
      assert(one.inner.left >= one.left + 3 && one.inner.right <= one.right - 3 && Math.abs(one.inner.top + one.inner.bottom - one.top - one.bottom) < 0.6, `${width} px: ${one.name} does not stand in the middle of its key`);
      before = one.right;
    }
  }
  await page.setViewportSize({ width: 390, height: 700 }); await page.waitForTimeout(200);
  if (process.env.KEYBASH_SCREENSHOT) await page.screenshot({ path: process.env.KEYBASH_SCREENSHOT });

  stage = 'its keys';
  await page.locator('.xterm-helper-textarea').focus();
  for (const [name, bytes] of [['esc', '\x1b'], ['tab', '\t'], ['up', '\x1b[A'], ['down', '\x1b[B'], ['right', '\x1b[C'], ['left', '\x1b[D']]) {
    await sent(() => key(name).tap(), bytes, `${name} sent something else`);
    assert.equal(await typing(), true, `${name} took the keys from the terminal, and so its keyboard`);
  }
  await sent(async () => { for (let i = 0; i < 5; i++) await key('left').tap(); }, '\x1b[D'.repeat(5), 'quick touches were lost');
  // With the keyboard down they do not call it up; Ctrl does.
  await page.evaluate(() => document.activeElement.blur());
  await sent(() => key('up').tap(), '\x1b[A', 'an arrow without the keyboard');
  assert.equal(await typing(), false, 'an arrow called the keyboard up');
  await key('ctrl').tap();
  assert.deepEqual([await typing(), await lit()], [true, true], 'Ctrl does not wait for a letter');
  await key('ctrl').tap(); assert.equal(await lit(), false, 'Ctrl stays lit when pressed again');

  stage = 'Ctrl and a letter';
  const letter = value => page.keyboard.insertText(value);
  for (const [value, bytes] of [['c', '\x03'], ['C', '\x03'], ['l', '\x0c'], ['[', '\x1b'], ['5', '5'], ['ə', '\xc9\x99']]) {
    await key('ctrl').tap();
    await sent(() => letter(value), bytes, `Ctrl and ${value}`);
    assert.equal(await lit(), false, `Ctrl stays lit after ${value}`);
  }
  await sent(() => letter('c'), 'c', 'Ctrl held on to the next letter');
  await key('ctrl').tap();
  await sent(() => key('right').tap(), '\x1b[1;5C', 'Ctrl and an arrow'); assert.equal(await lit(), false);
  // Ctrl and V is a paste, as on a computer, and never a key (ADR 0012).
  await page.evaluate(() => { labClipboard = 'KB_PASTE'; });
  await key('ctrl').tap();
  await sent(() => letter('v'), config.Mode === 'linux' ? '\x1b[200~KB_PASTE\x1b[201~' : 'KB_PASTE', 'Ctrl and V');
  // A text of one letter is a text, whatever Ctrl waits for.
  await page.evaluate(() => { labClipboard = 'd'; });
  await key('ctrl').tap();
  await sent(() => page.getByRole('button', { name: 'Paste', exact: true }).tap(), config.Mode === 'linux' ? '\x1b[200~d\x1b[201~' : 'd', 'Ctrl changed a paste');
  assert.equal(await lit(), false, 'Ctrl waits on after a paste');

  // A program that asks the terminal something is answered, and Ctrl waits on.
  await page.locator('.xterm-helper-textarea').focus();
  if (config.Mode === 'linux') { await page.keyboard.press('Control+c'); await command("sleep 1; printf '\\033[6n'"); }
  await page.evaluate(() => { labSent.length = 0; });
  await key('ctrl').tap();
  if (config.Mode !== 'linux') await printed('\x1b[6n');
  await page.waitForFunction(() => /\x1b\[\d+;\d+R/.test(String.fromCharCode(...labSent)), undefined, { timeout: 5000 });
  assert.equal(await lit(), true, 'a program\'s question took the Ctrl');
  await key('ctrl').tap();

  stage = 'a word the keyboard keeps';
  await page.locator('.xterm-helper-textarea').focus();
  assert.equal(await page.locator('.xterm-helper-textarea').getAttribute('autocomplete'), 'off');
  await sent(async () => { await unfinished('n'); await unfinished('ng'); }, '', 'an unfinished word was sent');
  await sent(() => key('tab').tap(), 'ng\t', 'Tab did not take the word with it, once');
  await sent(() => letter('x'), 'x', 'the word came again');
  await sent(async () => { await key('ctrl').tap(); await unfinished('c'); }, '\x03', 'Ctrl waits for the word to end');
  await sent(async () => { await unfinished('ab'); await key('ctrl').tap(); await unfinished('u'); }, 'ab\x15', 'Ctrl lost the word before it');
  await sent(() => letter('y'), 'y', 'a letter came again');

  stage = 'an arrow held down';
  const [x, y] = await middle(key('left'));
  await page.evaluate(() => { labSent.length = 0; });
  await touch('touchStart', x, y); await page.waitForTimeout(1000); await touch('touchEnd');
  const held = await page.evaluate(() => String.fromCharCode(...labSent));
  assert(/^(?:\x1b\[D){3,12}$/.test(held), `a held arrow sent ${JSON.stringify(held)}`);
  await sent(() => page.waitForTimeout(300), '', 'the arrow went on after the finger left');
  await sent(() => key('left').tap(), '\x1b[D', 'the next touch was taken for the held one');
  // A finger that slides off the key and leaves elsewhere presses nothing more.
  await touch('touchStart', x, y); await page.waitForTimeout(700); await touch('touchMove', x, y - 200); await touch('touchEnd');
  await sent(() => page.waitForTimeout(300), '', 'the arrow went on after the finger slid off it');

  stage = 'a finger over the terminal';
  if (config.Mode === 'linux') { await page.keyboard.press('Control+c'); await command("clear; seq -f 'kb-line-%04g' 1 200"); await visible('kb-line-0200'); }
  else { await printed('\x1b[2J' + Array.from({ length: 200 }, (_, i) => `\r\nkb-line-${String(i + 1).padStart(4, '0')}`).join('')); await visible('kb-line-0200'); }
  const first = async () => Number(/kb-line-(\d{4})/.exec(await text())[1]), bottom = await first();
  await sent(() => swipe(10), '', 'a finger over what was printed typed something');
  assert.equal(await first(), bottom - 10, 'the lines did not move with the finger');
  await swipe(-4); assert.equal(await first(), bottom - 6, 'the lines did not move back with the finger');
  // A key of the row brings the end back, as any key does.
  await key('esc').tap(); await page.waitForTimeout(120); assert.equal(await first(), bottom, 'a key left the terminal scrolled back');
  assert.deepEqual(await page.evaluate(() => [getComputedStyle(document.documentElement).overscrollBehaviorY, getComputedStyle(document.querySelector('.xterm-screen')).touchAction]), ['none', 'pinch-zoom'], 'the browser may take the finger, and reload the page');
  // A program with the whole screen gets a wheel's arrows, in the form it asked for.
  if (config.Mode === 'linux') { await page.keyboard.press('Control+c'); await command("printf '\\033[?1049h\\033[?1hKB_WHOLE'; sleep 3; printf '\\033[?1l\\033[?1049l'"); }
  else await printed('\x1b[?1049h\x1b[?1hKB_WHOLE');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('KB_WHOLE') && !document.querySelector('.xterm-rows').innerText.includes('kb-line'), undefined, { timeout: 5000 });
  await sent(() => swipe(3), '\x1bOA\x1bOA\x1bOA', 'a finger over a program that has the screen');
  await sent(() => key('down').tap(), '\x1bOB', 'an arrow in the form the program did not ask for');
  if (config.Mode !== 'linux') await printed('\x1b[?1l\x1b[?1049l');
  await visible('kb-line-0200');

  stage = 'what the keyboard leaves in sight';
  const session = () => page.evaluate(() => { const box = element => { const { top, bottom } = element.getBoundingClientRect(); return [Math.round(top), Math.round(bottom)]; }; return { session: box(document.querySelector('.session')), row: box(document.querySelector('.keys'))[1], bar: getComputedStyle(document.querySelector('.bar')).display !== 'none', rows: Number(document.getElementById('size').textContent.split(' × ')[1]) }; });
  const all = await session();
  assert.deepEqual([all.session, all.row, all.bar], [[0, 700], 700, true]);
  const covered = async left => { await page.evaluate(value => labLeft(value), left); await page.waitForTimeout(250); return session(); };
  let now = await covered({ height: 400, top: 0, scale: 1 });
  assert.deepEqual([now.session, now.row, now.bar], [[0, 400], 400, true], 'the keyboard covers the keys'); assert(now.rows < all.rows, 'the server was not told of fewer rows');
  now = await covered({ height: 400, top: 90, scale: 1 });
  assert.deepEqual([now.session, now.row], [[90, 490], 490], 'the browser moved the page, and the keys did not follow');
  now = await covered({ height: 190, top: 0, scale: 1 });
  assert.deepEqual([now.session, now.row, now.bar], [[0, 190], 190, false], 'a phone on its side keeps its bar and no lines'); assert(now.rows >= 7, `${now.rows} rows are left on a phone on its side`);
  now = await covered({ height: 350, top: 40, scale: 2 }); assert.deepEqual(now, all, 'a pinch was taken for a keyboard');
  now = await covered({ height: 640, top: 0, scale: 1 }); assert.deepEqual(now, all, 'the address bar was taken for a keyboard');
  assert.deepEqual(await covered(null), all, 'the session did not come back to its size');

  if (config.Mode === 'linux') {
    stage = 'a real shell';
    await page.keyboard.press('Control+c'); await command('clear'); await page.waitForTimeout(300);
    await page.locator('.xterm-helper-textarea').focus();
    await letter('ls -d /us'); await key('tab').tap(); await visible('ls -d /usr/'); await page.keyboard.press('Enter');
    await command("printf 'KB_%s\\n' WAITS; sleep 30"); await visible('KB_WAITS');
    await key('ctrl').tap(); await letter('c'); await visible('^C');
    await command("printf 'KB_%s\\n' STOPPED"); await visible('KB_STOPPED');
    await command('clear'); await page.waitForTimeout(300);
    await key('up').tap(); await key('up').tap(); await visible("printf 'KB_%s\\n' STOPPED"); await page.keyboard.press('Enter'); await visible('KB_STOPPED');
  }

  stage = 'the end';
  await page.getByRole('button', { name: 'Disconnect', exact: true }).tap();
  await page.locator('#status').filter({ hasText: 'Not connected' }).waitFor({ state: 'attached' });
  assert.equal(await row.isVisible(), false, 'the keys stay after the session');
  assert.deepEqual(outbound, []); assert.deepEqual(errors, []);
  console.log('Terminal under a finger: the keys, Ctrl, unfinished words, a held arrow, scrolling, and the room a keyboard leaves');
} catch (error) {
  console.log('phone terminal test stage:', stage, errors);
  throw error;
} finally { await context.close(); await browser.close(); }
