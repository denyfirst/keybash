import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { signedIn } from './page-key-check.mjs';
import { FakeWindows, cat, plain, resetGraphics, createSurface, mapSurface, startFrame, endFrame, progressive } from './fake-windows.mjs';

// The desktop under a finger (remote-desktop-touch.mjs): a phone's screen,
// touches from the browser's own input, and a stand-in for Windows that says
// what it was told. The phone's keyboard is not there to be opened, so the page
// is made as small as it would leave it.
const config = JSON.parse(readFileSync(0, 'utf8'));
const origin = new URL(config.Origin);
assert.equal(origin.protocol, 'https:'); assert.equal(origin.hostname, '127.0.0.1');
assert.match(config.Record, /^[a-f0-9]{32}$/);
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const errors = [];

// A desktop's page, open and drawn, and the Windows behind it.
async function open({ width, height, phone = true, platform = null, whole = true }) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width, height }, ...(phone ? { deviceScaleFactor: 3, hasTouch: true, isMobile: true } : {}) });
  await signedIn(context, config);
  if (!whole) await context.addInitScript(() => { delete Element.prototype.requestFullscreen; });
  if (platform) await context.addInitScript(platform => Object.defineProperty(navigator, 'platform', { value: platform }), platform);
  await context.addInitScript(() => {
    // What is in sight of the page: all of it, until a step says otherwise.
    const seen = new EventTarget();
    let left = null;
    Object.defineProperties(seen, { height: { get: () => left ?? innerHeight }, offsetTop: { get: () => 0 }, scale: { get: () => 1 } });
    Object.defineProperty(globalThis, 'visualViewport', { value: seen });
    globalThis.labLeft = height => { left = height; seen.dispatchEvent(new Event('resize')); };
    // Never the workstation's own clipboard.
    globalThis.labClipboard = '';
    Object.defineProperty(navigator, 'clipboard', { value: { async readText() { return labClipboard; }, async writeText() { throw new Error('nothing is copied here'); } } });
    document.addEventListener('securitypolicyviolation', event => { if (!event.blockedURI.endsWith('/favicon.ico')) throw new Error(`refused by the page's policy: ${event.violatedDirective}`); });
  });
  const page = await context.newPage(), devtools = await context.newCDPSession(page);
  page.on('pageerror', error => errors.push(`${error.name}: ${error.message}`));
  page.on('request', request => { if (!request.url().startsWith(config.Origin + '/') && !request.url().startsWith('blob:' + config.Origin + '/')) errors.push('a request to somewhere else'); });
  const made = {};
  await page.route(config.Origin + '/api/remote/open', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ lease: 'a'.repeat(43) }) }));
  await page.routeWebSocket(config.Origin.replace('https:', 'wss:') + '/api/remote/desktop', ws => {
    made.socket = ws; made.windows = new FakeWindows(bytes => ws.send(Buffer.from(bytes)));
    ws.onMessage(data => { if (typeof data !== 'string') made.windows.read(new Uint8Array(data)); });
  });
  await page.goto(`${config.Origin}/remote/rdp/${config.Record}`);
  await page.locator('#status').filter({ hasText: 'Connected' }).waitFor({ state: 'attached' });
  const { windows, socket } = made;
  await windows.graphics(); await windows.sizes();
  // Windows takes the size it was asked for, and draws it.
  let frame = 0;
  const draw = async ([w, h]) => {
    frame++;
    windows.send(7, plain(cat(resetGraphics(w, h), createSurface(frame, w, h), mapSurface(frame), startFrame(frame), progressive(frame, w, h), endFrame(frame))));
    await page.waitForFunction(([w, h]) => { const c = document.getElementById('screen-canvas'); return c.width === w && c.height === h; }, [w, h]);
    await page.waitForTimeout(150);
  };
  await draw(windows.asked);
  // A finger, or two: [[x, y], …] from the top left of the desktop's space.
  const box = await page.locator('#desktop').boundingBox();
  const touch = (type, ...points) => devtools.send('Input.dispatchTouchEvent', { type, touchPoints: points.map(([x, y], id) => ({ x: box.x + x, y: box.y + y, id })) });
  const wait = ms => page.waitForTimeout(ms);
  // What a step told Windows, once it has said as much as is wanted, and a
  // moment later still nothing more.
  const told = async (step, least = 0) => {
    windows.acts.length = 0;
    await step();
    for (let i = 0; i < 40 && windows.acts.length < least; i++) await wait(50);
    await wait(200);
    return [...windows.acts];
  };
  const tap = async (...at) => { await touch('touchStart', ...at); await wait(30); await touch('touchEnd'); };
  // A finger's way, slowly enough that the pointer goes as far as it does.
  const slide = async (points, [dx, dy], steps = 10) => { for (let i = 1; i <= steps; i++) { await touch('touchMove', ...points.map(([x, y]) => [x + dx * i / steps, y + dy * i / steps])); await wait(40); } };
  // The desktop's pixel the drawn pointer's tip is on, and how the picture stands.
  const seen = () => page.evaluate(() => {
    const space = document.getElementById('desktop').getBoundingClientRect(), canvas = document.getElementById('screen-canvas'), picture = canvas.getBoundingClientRect(), spot = document.querySelector('.touch-pointer'), at = new DOMMatrix(getComputedStyle(spot).transform), k = picture.width / canvas.width;
    return { k, x: Math.floor((at.e - (picture.left - space.left)) / k), y: Math.floor((at.f - (picture.top - space.top)) / k), shown: spot.checkVisibility(),
      inSight: at.e >= 0 && at.f >= 0 && at.e <= space.width && at.f <= space.height, left: picture.left - space.left, top: picture.top - space.top, right: space.right - picture.right, bottom: space.bottom - picture.bottom };
  });
  return { context, page, windows, socket, draw, touch, wait, told, tap, slide, seen, devtools };
}
const near = (a, b, by, words) => assert.ok(Math.abs(a - b) <= by, `${words}: ${a}, not ${b}`);
const place = act => act.split(' ').at(-1).split(',').map(Number);

// ---- the pointer, the picture and the keys, on a phone held upright ----
async function fingers(say) {
  const at = await open({ width: 360, height: 652 }), { page, windows, touch, wait, told, tap, slide, seen } = at;
  // 1. Windows gets more room than the phone has points, in the phone's shape.
  say('the size');
  const [width, height] = windows.asked;
  assert.ok(width === 640 && height > width && height <= 1080, `Windows was asked for ${windows.asked}`);
  let now = await seen();
  near(now.k, 360 / 640, 0.02, 'the picture does not fill the phone');
  assert.ok(now.shown && now.inSight, 'there is no pointer to see');
  assert.deepEqual([now.x, now.y], [width / 2, height / 2], 'the pointer does not start in the middle');

  // 2. One finger moves the pointer, as far as the finger goes, and presses
  //    nothing. A quick one carries it further.
  say('one finger');
  let acts = await told(async () => { await touch('touchStart', [100, 400]); await slide([[100, 400]], [60, -80]); await touch('touchEnd'); }, 5);
  assert.ok(acts.length >= 5 && acts.every(act => act.startsWith('move ')), `a finger on its way pressed something: ${acts}`);
  let moved = await seen();
  assert.deepEqual(place(acts.at(-1)), [moved.x, moved.y], 'the pointer is not drawn where Windows was told');
  // Less the little way that told it from a tap.
  near(moved.x - now.x, 60 / now.k, 14, 'across'); near(now.y - moved.y, 80 / now.k, 18, 'up');
  now = moved;
  await told(async () => { await touch('touchStart', [100, 200]); for (let i = 1; i <= 4; i++) { await touch('touchMove', [100, 200 + i * 40]); await wait(12); } await touch('touchEnd'); }, 1);
  moved = await seen();
  assert.ok(moved.y - now.y > 160 / now.k * 1.15, `a quick finger took the pointer only ${moved.y - now.y}`);
  now = moved; await wait(250);

  // 3. A tap clicks where the pointer is, not where the finger is.
  say('a tap');
  const there = `${now.x},${now.y}`;
  assert.deepEqual(await told(() => tap([30, 40]), 2), [`down left ${there}`, `up left ${there}`]);
  await wait(300);
  assert.deepEqual(await told(async () => { await tap([200, 500]); await wait(60); await tap([212, 507]); }, 4), [`down left ${there}`, `up left ${there}`, `down left ${there}`, `up left ${there}`], 'two taps are no double click');
  await wait(300);
  assert.deepEqual(await told(() => tap([150, 500], [230, 500]), 2), [`down right ${there}`, `up right ${there}`], 'two fingers are no right click');
  assert.deepEqual(await told(() => tap([100, 500], [180, 500], [260, 500])), [], 'three fingers did something');
  // Rested, it is no tap.
  assert.deepEqual(await told(async () => { await touch('touchStart', [200, 500]); await wait(450); await touch('touchEnd'); }), []);

  // 4. Tapped, then held: it takes hold, and the finger drags. The press comes
  //    later than Windows would take for a double click.
  say('a drag');
  let pressed = 0;
  acts = await told(async () => {
    await tap([200, 400]); await wait(60); await touch('touchStart', [200, 400]);
    const from = Date.now(); while (windows.acts.length < 3 && Date.now() - from < 2000) await wait(10);
    pressed = Date.now() - from;
    assert.equal(await page.locator('.touch-pointer').getAttribute('data-held'), '', 'nothing shows that it took hold');
    await slide([[200, 400]], [60, 0]); await touch('touchEnd');
  }, 8);
  assert.deepEqual(acts.slice(0, 3), [`down left ${there}`, `up left ${there}`, `down left ${there}`]);
  assert.ok(pressed > 380, `a hold pressed after ${pressed} ms, a double click to Windows`);
  moved = await seen();
  assert.ok(acts.slice(3, -1).every(act => act.startsWith('move ')) && acts.at(-1) === `up left ${moved.x},${moved.y}` && moved.x > now.x + 80, `the drag: ${acts}`);
  // Let go by the browser, as when a call comes in, it does not stay pressed.
  await wait(300);
  acts = await told(async () => { await tap([200, 400]); await wait(60); await touch('touchStart', [200, 400]); await wait(700); await touch('touchCancel'); }, 4);
  assert.equal(acts.filter(act => act.startsWith('down')).length, 2); assert.ok(acts.at(-1).startsWith('up left'), `it stayed pressed: ${acts}`);
  // A tap and then, at once, a finger on its way: nothing is taken along.
  await wait(300);
  acts = await told(async () => { await tap([200, 400]); await wait(40); await touch('touchStart', [200, 400]); await slide([[200, 400]], [-50, 0], 5); await wait(500); await touch('touchEnd'); }, 4);
  assert.ok(acts.length > 3 && acts.slice(0, 2).join() === `down left ${acts[0].split(' ').at(-1)},up left ${acts[0].split(' ').at(-1)}` && acts.slice(2).every(act => act.startsWith('move ')), `a quick finger dragged: ${acts}`);
  now = await seen(); await wait(300);

  // 5. Two fingers scroll, and the page goes with them.
  say('two fingers scroll');
  const turned = async way => { const said = await told(async () => { await touch('touchStart', [150, 300], [230, 300]); await slide([[150, 300], [230, 300]], way); await touch('touchEnd'); }, 3); return said; };
  const sum = said => said.reduce((n, act) => n + Number(act.split(' ').at(-1)), 0);
  acts = await turned([0, -90]);
  assert.ok(acts.every(act => /^wheel -?\d+$/.test(act)), `a scroll did more: ${acts}`);
  // 90 points are 160 of the desktop's pixels, about three notches of 120.
  near(sum(acts), -90 / now.k / 54 * 120, 75, 'fingers going up');
  assert.ok(sum(await turned([0, 90])) > 200, 'fingers going down');
  acts = await turned([-90, 0]);
  assert.ok(acts.every(act => act.startsWith('wheel across ')) && sum(acts) > 200, `fingers going left: ${acts}`);
  const still = await seen(); assert.deepEqual([still.x, still.y, still.k], [now.x, now.y, now.k], 'a scroll moved the pointer or the picture');

  // 6. A pinch makes the picture larger, here alone. What is between the
  //    fingers stays there, the picture leaves no gap, and the pointer comes
  //    along to what is in sight.
  say('a pinch');
  const pinch = async (from, to, x = 180, y = 150) => { await touch('touchStart', [x - from, y], [x + from, y]); for (let i = 1; i <= 10; i++) { const r = from + (to - from) * i / 10; await touch('touchMove', [x - r, y], [x + r, y]); await wait(20); } await touch('touchEnd'); await wait(100); };
  const asked = windows.wanted.length;
  acts = await told(() => pinch(30, 75));
  assert.ok(acts.every(act => act.startsWith('move ')), `a pinch pressed something: ${acts}`);
  let large = await seen();
  assert.ok(large.k > now.k * 1.7 && large.k < now.k * 2.6, `a pinch made ${now.k} ${large.k}`);
  near((150 - large.top) / large.k, (150 - now.top) / now.k, 30, 'what was between the fingers went elsewhere');
  assert.ok(large.inSight && large.left <= 0.5 && large.top <= 0.5 && large.right <= 0.5 && large.bottom <= 0.5, `out of sight, or a gap: ${JSON.stringify(large)}`);
  // The picture follows the pointer to the desktop's corner.
  for (let i = 0; i < 6; i++) { await touch('touchStart', [40, 60]); await slide([[40, 60]], [250, 400], 5); await touch('touchEnd'); }
  const corner = await seen();
  assert.deepEqual([corner.x, corner.y], [width - 1, height - 1], 'the pointer cannot reach the corner');
  assert.ok(corner.inSight && Math.abs(corner.right) < 1 && Math.abs(corner.bottom) < 1, 'the corner is out of sight');
  // No larger than three times, and no smaller than the whole.
  for (let i = 0; i < 4; i++) await pinch(20, 150); large = await seen(); near(large.k, 3, 0.02, 'the largest');
  for (let i = 0; i < 6; i++) await pinch(150, 20); const whole = await seen(); near(whole.k, now.k, 0.001, 'the whole');
  await wait(900); assert.equal(windows.wanted.length, asked, 'a pinch asked Windows for another size');

  // 7. Windows' own pointer is drawn, with its tip where it points.
  say('the pointer’s picture');
  windows.pointer(1, 16, 16, new Uint8Array(32).fill(0xff), new Uint8Array(32));
  await page.locator('.touch-pointer img').waitFor();
  assert.equal(await page.evaluate(() => { const image = document.querySelector('.touch-pointer img'); return image.src.startsWith('blob:') && image.naturalWidth === 16 && !document.querySelector('.touch-pointer svg').checkVisibility(); }), true);

  // 8. The keyboard. Its button brings up the field the phone types into and
  //    the keys above it; taps on the desktop leave it up.
  say('the keyboard');
  const key = name => page.locator(`.keys [data-key=${name}]`), typing = () => page.evaluate(() => document.activeElement.id === 'typing' && document.querySelector('.keys').checkVisibility());
  const lit = name => key(name).getAttribute('aria-pressed').then(said => said === 'true');
  assert.equal(await page.locator('.keys').isVisible(), false, 'the keys show without the keyboard');
  await page.locator('#keyboard').tap(); assert.equal(await typing(), true, 'the keyboard’s button did nothing');
  await page.setViewportSize({ width: 360, height: 330 }); await wait(300);
  const held = await seen();
  near(held.k, now.k, 0.001, 'the keyboard made the picture smaller'); assert.ok(held.inSight, 'the keyboard covers the pointer');
  const rows = await page.evaluate(() => { const box = element => { const { left, top, right, bottom } = element.getBoundingClientRect(); return { left, top, right, bottom }; }; return { row: box(document.querySelector('.keys')), space: box(document.getElementById('desktop')), keys: [...document.querySelectorAll('.keys button')].map(button => ({ name: button.getAttribute('aria-label') ?? button.textContent, ...box(button) })) }; });
  assert.deepEqual(rows.keys.map(one => one.name), ['Esc', 'Tab', 'Ctrl', 'Alt', 'Windows', 'Left arrow', 'Up arrow', 'Down arrow', 'Right arrow']);
  assert.ok(Math.abs(rows.row.bottom - 330) < 0.5 && rows.space.bottom <= rows.row.top + 0.5 && rows.keys.every((one, i) => one.bottom - one.top >= 43.9 && one.right - one.left >= 28 && one.right <= 360 && (i === 0 || one.left >= rows.keys[i - 1].right - 0.5)), `the keys: ${JSON.stringify(rows)}`);
  const spot = `${held.x},${held.y}`;
  assert.deepEqual(await told(() => tap([100, 60]), 2), [`down left ${spot}`, `up left ${spot}`]);
  assert.equal(await typing(), true, 'a tap on the desktop put the keyboard away');
  const type = text => page.keyboard.insertText(text), letter = c => [`text ${c}`, `text up ${c}`];
  const pressedKey = (...codes) => [...codes.map(c => `key ${c}`), ...codes.toReversed().map(c => `key up ${c}`)];
  assert.deepEqual(await told(() => type('aЖə'), 6), [...'aЖə'].flatMap(letter), 'letters');
  assert.deepEqual(await told(() => type('😀'), 4), ['text \ud83d', 'text \ude00', 'text up \ud83d', 'text up \ude00'], 'an emoji');

  say('the keys');
  // A keyboard that names its keys, and one that only changes its field.
  const unnamed = (name, code) => page.evaluate(([key, keyCode]) => document.getElementById('typing').dispatchEvent(new KeyboardEvent('keydown', { key, keyCode, bubbles: true, cancelable: true })), [name, code]);
  for (const [name, code, scan] of [['Enter', 13, '1c'], ['Backspace', 8, '0e'], ['Tab', 9, '0f']]) assert.deepEqual(await told(() => unnamed(name, code), 2), pressedKey(scan), name);
  const field = change => page.evaluate(change => { const field = document.getElementById('typing'); field.value = change === 'word' ? '' : change === 'one' ? field.value.slice(0, -1) : field.value + change; field.dispatchEvent(new InputEvent('input', { bubbles: true })); }, change);
  assert.deepEqual(await told(() => field('one'), 2), pressedKey('0e'), 'one letter back');
  assert.deepEqual(await told(() => field('\n'), 2), pressedKey('1c'), 'a line end');
  // With nothing typed before it, a keyboard that deletes a word deletes one letter at most.
  await page.locator('#keyboard').tap(); await page.locator('#keyboard').tap();
  assert.deepEqual(await told(() => field('word'), 2), pressedKey('0e'), 'a word back, where none was typed');
  for (const [name, scan] of [['Escape', '01'], ['Tab', '0f'], ['ArrowLeft', 'e04b'], ['ArrowUp', 'e048'], ['ArrowDown', 'e050'], ['ArrowRight', 'e04d'], ['MetaLeft', 'e05b']]) assert.deepEqual(await told(() => key(name).tap(), 2), pressedKey(scan), name);
  // Ctrl and Alt wait, lit, for the key that goes with them, and go out with it.
  await key('ControlLeft').tap(); assert.equal(await lit('ControlLeft'), true);
  assert.deepEqual(await told(() => type('c'), 4), pressedKey('1d', '2e'), 'Ctrl+C'); assert.equal(await lit('ControlLeft'), false);
  assert.deepEqual(await told(() => type('c'), 2), letter('c'), 'Ctrl stayed down');
  await key('ControlLeft').tap(); await key('ControlLeft').tap(); assert.equal(await lit('ControlLeft'), false, 'Ctrl does not go out');
  await key('AltLeft').tap(); assert.deepEqual(await told(() => key('Tab').tap(), 4), pressedKey('38', '0f'), 'Alt+Tab');
  await key('ControlLeft').tap(); await key('AltLeft').tap(); assert.deepEqual(await told(() => key('ArrowUp').tap(), 6), pressedKey('1d', '38', 'e048'), 'Ctrl+Alt+Up');
  await key('ControlLeft').tap(); assert.deepEqual(await told(() => tap([100, 60]), 4), ['key 1d', `down left ${spot}`, `up left ${spot}`, 'key up 1d'], 'Ctrl and a click');
  await key('ControlLeft').tap(); assert.deepEqual(await told(() => type('ə'), 2), letter('ə'), 'a letter no key has');
  // The Windows key held waits for a letter, as for Win+R; an arrow held repeats.
  const rest = async (name, ms) => { const b = await key(name).boundingBox(), d = await page.locator('#desktop').boundingBox(), p = [b.x + b.width / 2 - d.x, b.y + b.height / 2 - d.y]; await touch('touchStart', p); await wait(ms); await touch('touchEnd'); };
  assert.deepEqual(await told(() => rest('MetaLeft', 600)), []); assert.equal(await lit('MetaLeft'), true);
  assert.deepEqual(await told(() => type('r'), 4), pressedKey('e05b', '13'), 'Win+R'); assert.equal(await lit('MetaLeft'), false);
  acts = await told(() => rest('ArrowDown', 900)); assert.ok(acts.length >= 8 && acts.length % 2 === 0 && acts.every((act, i) => act === (i % 2 ? 'key up e050' : 'key e050')), `an arrow held: ${acts}`);

  // 9. A word the keyboard keeps and then corrects: what changed is taken back.
  say('a corrected word');
  const unfinished = text => at.devtools.send('Input.imeSetComposition', { text, selectionStart: text.length, selectionEnd: text.length });
  assert.deepEqual(await told(async () => { await unfinished('t'); await unfinished('te'); await unfinished('teh'); await type('the '); }, 16), [...letter('t'), ...letter('e'), ...letter('h'), ...pressedKey('0e'), ...pressedKey('0e'), ...letter('h'), ...letter('e'), ...letter(' ')]);
  // Ctrl takes a letter the keyboard still keeps, and the field starts again.
  await key('ControlLeft').tap(); assert.deepEqual(await told(() => unfinished('c'), 4), pressedKey('1d', '2e'), 'Ctrl+C in a word');
  assert.deepEqual(await told(() => type('d'), 2), letter('d'), 'after Ctrl+C in a word');
  // Nothing of a finished line stays on the page.
  await told(() => type('secret'), 12); await told(() => unnamed('Enter', 13), 2);
  assert.equal(await page.locator('#typing').evaluate(field => /^_+$/.test(field.value)), true, 'a finished line stayed on the page');

  // 10. What the keyboard gives at once is checked as a paste is: several lines
  //     are shown first, and none of them presses Enter.
  say('a paste from the keyboard');
  for (const text of ['dir\ndel x\n', 'a\u202eb']) {
    assert.deepEqual(await told(() => type(text)), [], `typed unseen: ${JSON.stringify(text)}`);
    assert.equal(await page.locator('#paste-text').inputValue(), text); await wait(900);
    await page.locator('#paste-review button[value=cancel], #paste-review button.secondary').first().tap(); await wait(100);
  }
  // Ctrl then V is the page's own paste, and its review too.
  await page.evaluate(() => { labClipboard = 'one\ntwo'; }); await key('ControlLeft').tap();
  assert.deepEqual(await told(() => type('v')), []); assert.equal(await page.locator('#paste-text').inputValue(), 'one\ntwo');
  await page.locator('#paste-review button.secondary').first().tap(); await wait(900);
  assert.equal(windows.wanted.length, asked, 'the space the keyboard left was asked for as a size');

  // 11. Put away by the phone's own Back, the page hears of it by its size.
  say('the keyboard goes');
  assert.equal(await typing(), true, 'the keyboard did not come back after the paste');
  await page.setViewportSize({ width: 360, height: 652 }); await wait(200);
  assert.equal(await typing(), false); assert.equal(await page.locator('#keyboard').getAttribute('aria-pressed'), 'false');
  assert.equal(await page.locator('#typing').evaluate(field => /^_+$/.test(field.value)), true, 'what was typed stayed on the page');
  await wait(900); assert.equal(windows.wanted.length, asked, 'the same space was asked for again');

  // 12. Turned on its side with the keyboard up, how high it is cannot be known
  //     yet. Once the keyboard is gone, Windows is asked for that shape.
  say('turned');
  await page.locator('#keyboard').tap(); await page.setViewportSize({ width: 780, height: 150 }); await wait(1100);
  assert.equal(windows.wanted.length, asked, 'turned under the keyboard, a size was asked for that nobody knows');
  await page.setViewportSize({ width: 780, height: 320 }); await wait(1100);
  assert.equal(await typing(), false, 'the keyboard went, and its keys stayed');
  const [w, h] = windows.wanted.at(-1); assert.ok(w > h * 2 && h >= 500 && w <= 1920, `turned, Windows was asked for ${w} by ${h}`);
  await at.draw([w, h]); const turnedNow = await seen(); assert.ok(turnedNow.inSight && turnedNow.left >= -0.5 && turnedNow.right >= -0.5 && turnedNow.bottom >= -0.5, `turned: ${JSON.stringify(turnedNow)}`);

  // 13. The end: nothing of it stays.
  say('the end');
  await page.locator('#keyboard').tap(); await at.socket.close({ code: 4008, reason: 'remote-ended' });
  await page.locator('#status').filter({ hasText: 'Session ended' }).waitFor({ state: 'attached' });
  assert.deepEqual(await page.evaluate(() => [document.activeElement === document.body, document.querySelector('.touch-pointer').checkVisibility(), document.querySelector('.keys').checkVisibility(), document.getElementById('keyboard').disabled, document.getElementById('screen-canvas').width]), [true, false, false, true, 0]);
  await at.context.close();
}

const buttons = page => page.evaluate(() => [...document.querySelectorAll('.tools button')].filter(one => one.checkVisibility() && !one.closest('.menu')).map(one => one.id));
// ---- the bar, its menu and its handle, at a phone's sizes ----
async function bar(say) {
  say('an iPhone, which has no full screen for a page');
  const iPhone = await open({ width: 390, height: 664, platform: 'iPhone', whole: false });
  assert.deepEqual(await buttons(iPhone.page), ['screen', 'copy', 'paste', 'keyboard', 'disconnect'], 'the bar’s buttons on an iPhone');
  await iPhone.context.close();
  for (const [width, height] of [[360, 652], [780, 300], [320, 430]]) {
    const { page, context, wait, windows } = await open({ width, height });
    // The page looks at its room again once a picture of it is drawn, however long that takes here.
    const painted = () => page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 50)))));
    for (const full of [false, true]) {
      say(`the bar at ${width} by ${height}${full ? ', full screen' : ''}`);
      if (full) { await page.locator('#fullscreen').tap(); await page.waitForFunction(() => document.fullscreenElement); await wait(400); }
      assert.deepEqual(await buttons(page), ['screen', 'copy', 'paste', 'keyboard', 'fullscreen', 'disconnect'], 'the bar’s buttons');
      await page.locator('#screen').tap();
      // Every choice can be reached: in sight, or scrolled to.
      for (const name of ['Fit to window', '1920 × 1080', 'Smooth', 'Sharp', 'Ctrl+Alt+Del']) {
        const item = page.locator('#screen-menu button').filter({ hasText: name }); await item.scrollIntoViewIfNeeded();
        const on = await item.evaluate(button => { const b = button.getBoundingClientRect(), top = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2); return b.height >= 39.9 && b.left >= 0 && b.right <= innerWidth && b.top >= 0 && b.bottom <= innerHeight && button.contains(top); });
        assert.ok(on, `${name} is out of reach`);
      }
      // The two pictures are in sight at once, with nothing scrolled.
      if (width !== 320) assert.equal(await page.evaluate(() => { const menu = document.getElementById('screen-menu'); menu.scrollTop = 0; return [...menu.querySelectorAll('[data-picture]')].every(one => one.getBoundingClientRect().bottom <= Math.min(innerHeight, menu.getBoundingClientRect().bottom)); }), true, 'the pictures are not in sight');
      windows.acts.length = 0; await page.locator('#screen-menu [data-special]').tap(); await wait(150);
      assert.deepEqual(windows.acts, ['key 1d', 'key 38', 'key e053', 'key up e053', 'key up 38', 'key up 1d'], 'Ctrl+Alt+Del');
    }
    // A keyboard that covers the full screen, and makes nothing smaller itself:
    // the keys stand on it all the same.
    await page.locator('#keyboard').tap(); await page.evaluate(left => labLeft(left), height - 150); await painted();
    const [low, shown] = await page.evaluate(() => [document.querySelector('.keys').getBoundingClientRect().bottom, document.getElementById('desktop').clientHeight]);
    assert.ok(Math.abs(low - (height - 150)) < 0.6 && shown > 60, `in full screen the keys end at ${low}, over ${shown} px of the desktop`);
    await page.evaluate(() => labLeft(null));
    const back = () => page.evaluate(() => document.activeElement.id !== 'typing' && Math.abs(document.getElementById('desktop').getBoundingClientRect().bottom - innerHeight) <= 1);
    for (let i = 0; i < 30 && !await back(); i++) await painted();
    assert.equal(await back(), true, 'the full screen did not come back');
    // A tap on the desktop, and the bar steps aside. Its handle stays small under a finger.
    await page.locator('#desktop').tap({ position: { x: 60, y: height - 60 } });
    await page.locator('.session:not(.bar-shown)').waitFor({ timeout: 8000 }); await wait(250);
    const handle = await page.evaluate(() => { const b = document.querySelector('.bar-handle').getBoundingClientRect(), x = b.left + b.width / 2; return { height: b.height, takes: [2, 20, 40].map(y => document.elementFromPoint(x, y).className) }; });
    assert.ok(handle.height <= 12, `the handle is ${handle.height} px high`); assert.deepEqual(handle.takes, ['bar-handle', 'bar-handle', 'bar-handle'], 'a finger misses the handle');
    await page.locator('.bar-handle').tap(); await page.locator('.session.bar-shown').waitFor();
    await context.close();
  }
}

// ---- with a mouse nothing of it is there ----
async function mouse(say) {
  const { page, context, windows, told } = await open({ width: 1400, height: 900, phone: false });
  say('with a mouse');
  assert.deepEqual(await page.evaluate(() => ({ touch: document.querySelector('.session').classList.contains('touch'), shown: ['keyboard', 'special', 'zoom-in'].map(id => document.getElementById(id).checkVisibility()), keys: document.querySelector('.keys').checkVisibility(), pointer: document.querySelector('.touch-pointer').checkVisibility(), transform: document.getElementById('screen-canvas').style.transform })),
    { touch: false, shown: [false, true, true], keys: false, pointer: false, transform: '' });
  const space = await page.evaluate(() => { const d = document.getElementById('desktop'); return [Math.floor(d.clientWidth / 4) * 4, Math.floor(d.clientHeight / 2) * 2]; });
  assert.deepEqual(windows.asked, space, 'Windows was asked for another size');
  const box = await page.locator('#screen-canvas').boundingBox();
  // The state of the lock keys goes before the first of them.
  const said = async (step, least) => (await told(step, least)).filter(act => !act.startsWith('locks'));
  assert.deepEqual(await said(() => page.mouse.click(box.x + 100.5, box.y + 200.5), 3), ['move 100,200', 'down left 100,200', 'up left 100,200'], 'a click');
  assert.deepEqual(await said(() => page.keyboard.press('a'), 2), ['key 1e', 'key up 1e'], 'a key');
  // A PC's Windows key is down for as long as it is held, and so is a key with it.
  assert.deepEqual(await said(() => page.keyboard.down('Meta'), 1), ['key e05b'], 'the Windows key');
  assert.deepEqual(await said(() => page.keyboard.down('e'), 1), ['key 12'], 'Windows+E');
  assert.deepEqual(await said(async () => { await page.keyboard.up('e'); await page.keyboard.up('Meta'); }, 2), ['key up 12', 'key up e05b'], 'Windows+E let go');
  // AltGr and Q, a German keyboard's @, as Chrome, Edge and Firefox tell it on
  // Windows: with the character they say that neither Ctrl nor Alt is held.
  const ctrl = ['ControlLeft', 'Control', { ctrlKey: true }], altGr = ['AltRight', 'AltGraph', { ctrlKey: true, altKey: true }], at = ['KeyQ', '@', { modifierAltGraph: true }];
  const keys = steps => page.evaluate(steps => { for (const [type, [code, key, flags]] of steps) document.getElementById('desktop').dispatchEvent(new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true, ...flags })); }, steps);
  const typed = ['key 10', 'key up 10'];
  assert.deepEqual(await said(() => keys([['keydown', ctrl], ['keydown', altGr], ['keydown', at], ['keyup', at], ['keyup', ['ControlLeft', 'Control', { altKey: true }]], ['keyup', ['AltRight', 'AltGraph', {}]]]), 6), ['key 1d', 'key e038', ...typed, 'key up 1d', 'key up e038'], 'AltGr+Q in Chrome');
  assert.deepEqual(await said(() => keys([['keydown', ['AltRight', 'AltGraph', { modifierAltGraph: true }]], ['keydown', at], ['keyup', at], ['keyup', ['AltRight', 'AltGraph', {}]]]), 4), ['key e038', ...typed, 'key up e038'], 'AltGr+Q in Firefox');
  await context.close();
}

// ---- a Mac's keyboard, as its browsers tell of it ----
async function mac(say) {
  const { page, context, windows, wait, told } = await open({ width: 1400, height: 900, phone: false, platform: 'MacIntel' });
  say('a Mac');
  // Each step is an event's type, the key's code, its name, and what else is held.
  const keys = (...steps) => page.evaluate(steps => steps.map(([type, code, key, flags = {}]) => document.getElementById('desktop').dispatchEvent(new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true, ...flags }))), steps);
  const pressed = (...scans) => [...scans.map(scan => `key ${scan}`), ...scans.reverse().map(scan => `key up ${scan}`)];
  const command = ['keydown', 'MetaLeft', 'Meta', { metaKey: true }], up = ['keyup', 'MetaLeft', 'Meta'], held = { metaKey: true };
  const does = async (words, wanted, ...steps) => assert.deepEqual(await told(() => keys(...steps), wanted.length), wanted, words);
  // The number pad is always numbers there, so Windows' NumLock is on: the first key says so.
  await does('⌘C', ['locks 2', ...pressed('1d', '2e')], command, ['keydown', 'KeyC', 'c', held], up);
  await does('⌘C twice under one ⌘', [...pressed('1d', '2e'), ...pressed('1d', '2e')], command, ['keydown', 'KeyC', 'c', held], ['keydown', 'KeyC', 'c', held], up);
  await does('⌘⇧Z', ['key 2a', ...pressed('1d', '2c'), 'key up 2a'], command, ['keydown', 'ShiftLeft', 'Shift', { ...held, shiftKey: true }], ['keydown', 'KeyZ', 'z', { ...held, shiftKey: true }], ['keyup', 'ShiftLeft', 'Shift', held], up);
  await does('⌘E', pressed('e05b', '12'), command, ['keydown', 'KeyE', 'e', held], up);
  await does('⌘ and two arrows', ['key e05b', ...pressed('e04b'), ...pressed('e048'), 'key up e05b'], command, ['keydown', 'ArrowLeft', 'ArrowLeft', held], ['keydown', 'ArrowUp', 'ArrowUp', held], ['keyup', 'MetaRight', 'Meta']);
  await does('⌘ alone', pressed('e05b'), command, up);
  // Left for another program with ⌘Tab, the page is told nothing more: Start must not open later.
  await does('⌘Tab', [], command); await page.evaluate(() => { document.activeElement.blur(); document.getElementById('desktop').focus(); });
  await does('a key after ⌘Tab', ['locks 2', ...pressed('1e')], ['keydown', 'KeyA', 'a'], ['keyup', 'KeyA', 'a'], up);
  await does('the right Option', pressed('e038', '10'), ['keydown', 'AltRight', 'Alt', { altKey: true }], ['keydown', 'KeyQ', '@', { altKey: true }], ['keyup', 'KeyQ', '@', { altKey: true }], ['keyup', 'AltRight', 'Alt']);
  // Caps Lock goes down as it turns on, and up as it turns off. Clear is no NumLock.
  await does('Caps Lock', ['locks 6', 'locks 2'], ['keydown', 'CapsLock', 'CapsLock', { modifierCapsLock: true }], ['keyup', 'CapsLock', 'CapsLock']);
  await does('Clear', [], ['keydown', 'NumLock', 'Clear'], ['keyup', 'NumLock', 'Clear']);
  // ⌘V is left to the browser, whose paste comes as an event; Ctrl+V asks as the Paste button does.
  const asked = () => page.locator('#paste-text').inputValue();
  await page.evaluate(() => { labClipboard = 'one\ntwo'; });
  assert.deepEqual(await told(async () => assert.deepEqual(await keys(command, ['keydown', 'KeyV', 'v', held]), [false, true], '⌘V was kept from the browser')), [], '⌘V'); assert.equal(await asked(), '');
  await keys(up); await does('Ctrl+V', pressed('1d'), ['keydown', 'ControlLeft', 'Control', { ctrlKey: true }], ['keydown', 'KeyV', 'v', { ctrlKey: true }]);
  assert.equal(await asked(), 'one\ntwo'); await page.locator('#paste-review button.secondary').first().click(); await wait(100);
  assert.deepEqual(await page.evaluate(() => [document.getElementById('paste').title, document.getElementById('paste-text').placeholder, document.querySelector('#copy-panel .hint').textContent.split('. ').at(-1)]), ['Paste on the remote · ⌘V', 'Paste the text here with ⌘V', 'Select the text and press ⌘C.']);
  await context.close();
}

// The fingers take about as long as the other three, so those run beside them.
const chosen = process.env.KEYBASH_TOUCH_PART;
async function run(...parts) {
  for (const part of parts) {
    if (chosen && chosen !== part.name) continue;
    let stage = 'open';
    try { await part(now => { stage = now; }); } catch (error) { console.error(`not ok at: ${stage}\n${error.stack}`); process.exitCode = 1; }
  }
}
try {
  await Promise.all([run(fingers), run(bar, mouse, mac)]);
  assert.deepEqual(errors, []);
  if (!process.exitCode) console.log('Desktop under a finger: pointer, picture, keyboard, bar, nothing of it with a mouse, and a Mac’s keys');
} catch (error) {
  console.error(error.stack); process.exitCode = 1;
} finally {
  await browser.close();
}
