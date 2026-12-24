import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
const config = JSON.parse(readFileSync(0, 'utf8'));
// Reached by a name on port 443, as behind a gate: the browser maps
// keybash.test to the test's own loopback server and its port.
assert.equal(config.Origin, 'https://keybash.test'); assert.match(config.Address, /^127\.0\.0\.1:\d+$/);
const browser = await chromium.launch({ headless: true, args: ['--disable-3d-apis', `--host-resolver-rules=MAP keybash.test ${config.Address}`], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, acceptDownloads: true, viewport: { width: 1280, height: 900 } });
const page = await context.newPage(); const errors = [], external = [];
context.on('page', opened => { opened.on('pageerror', error => errors.push(error.name)); });
page.on('pageerror', error => errors.push(error.name));
// Only web requests count: a browser's own pages, such as Edge's downloads
// panel after a download, are not the page's.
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
const fixture = async path => {
  const response = await context.request.post('https://' + config.Address + path, { headers: { 'X-Fixture-Control': config.Control } });
  assert.equal(response.status(), 200, `fixture ${path}`);
  return response.json();
};
let stage = 'bootstrap';
let files;
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); const seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(seed, Math.floor(Date.now() / 30000))); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click(); await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();

  stage = 'the Files page';
  const { account } = await fixture('/__fixture/account');
  assert.match(account, /^[a-f0-9]{32}$/);
  // Files has its own page in the menu: the server as a folder, what it
  // allows in words, and the way into its Files page in a tab of its own.
  await page.goto(config.Origin + '/'); await settled();
  await page.locator('.rail-item[data-page=files]').click(); await page.waitForURL(config.Origin + '/files'); await page.locator('#files-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'Files');
  const drive = page.locator(`.drive-card[data-account="${account}"]`);
  await drive.waitFor();
  assert.equal(await page.locator('.drive-card').count(), 1, 'a server without file transfer is on the Files page');
  assert.equal(await drive.getAttribute('data-files'), 'both');
  assert.deepEqual(await drive.locator('.drive-rights li').allTextContents(), ['Download files', 'Upload, make folders, rename and delete']);
  assert.equal(await drive.locator('.drive-arrow').count(), 2, 'the folder does not show both ways');
  const open = drive.locator('a.drive-open');
  assert.equal(await open.getAttribute('href'), `/remote/files/${account}`);
  assert.deepEqual([await open.getAttribute('target'), await open.getAttribute('rel')], ['_blank', 'noopener']);

  stage = 'the card';
  await page.goto(config.Origin + '/'); await settled();
  const card = page.locator(`.server-card[data-account="${account}"]`);
  await card.waitFor();
  const link = card.locator('a.files-link');
  assert.equal(await link.getAttribute('href'), `/remote/files/${account}`);
  assert.deepEqual([await link.getAttribute('target'), await link.getAttribute('rel')], ['_blank', 'noopener']);
  assert.equal((await link.textContent()).trim(), 'Files');
  // Until its session is there the tab shows the opening screen where the
  // folder will be, in the page's own colours, from before any script.
  let letGo; const held = new Promise(resolve => { letGo = resolve; });
  await context.route(config.Origin + '/files.mjs', async route => { await held; await route.continue(); });
  [files] = await Promise.all([context.waitForEvent('page'), link.click()]);
  await files.locator('.opening-title').filter({ hasText: /^Connecting$/ }).waitFor();
  // The page paints once its styles are here, so nothing is judged before that.
  await files.waitForFunction(() => [...document.querySelectorAll('link[rel=stylesheet]')].every(link => link.sheet));
  assert(await files.locator('.files-card').isHidden(), 'an empty folder shows before the session');
  assert.deepEqual(await files.evaluate(() => [document.querySelector('.opening-how').textContent, document.querySelector('.opening').dataset.made, document.documentElement.scrollWidth <= innerWidth]), ['Files', '1', true]);
  letGo();
  await files.waitForFunction(() => document.body.dataset.stage === 'ready');
  await files.waitForFunction(() => document.querySelector('.opening').hidden, null, { timeout: 2000 });
  assert(await files.locator('.files-card').isVisible(), 'the folder did not take the opening screen’s place');
  await context.unroute(config.Origin + '/files.mjs');
  // One that is refused keeps the drawing, broken, under the reason.
  const busy = await context.newPage();
  await busy.route(config.Origin + '/api/remote/files', route => route.fulfill({ status: 503, headers: { 'X-Keybash-Capacity': 'full' }, body: '' }));
  await busy.goto(`${config.Origin}/remote/files/${account}`); await busy.locator('#ended').waitFor({ state: 'visible' });
  assert.match(await busy.locator('#notice').textContent(), /^Keybash is at its session limit\. Close an open session, or try again in a moment\.$/);
  assert.deepEqual(await busy.evaluate(() => [document.querySelector('.opening').dataset.state, document.querySelector('.opening-art').getBoundingClientRect().top > document.querySelector('#ended').getBoundingClientRect().bottom, document.querySelector('.files-card').checkVisibility()]), ['failed', true, false]);
  // It never got past Keybash: our own stop is red, at home, and no way is drawn.
  assert.deepEqual(await busy.evaluate(() => { const css = getComputedStyle(document.querySelector('.opening')); return [css.getPropertyValue('--made').trim(), css.getPropertyValue('--tool') === css.getPropertyValue('--insecure'), document.querySelector('.opening-way').checkVisibility(), document.querySelector('.opening-pool').checkVisibility()]; }), ['0', true, false, false], 'a refusal by Keybash is drawn at the server');
  await busy.close();
  await files.locator('#rows tr').first().waitFor();

  stage = 'the folder';
  assert.equal(await files.locator('#server-account').textContent(), 'deploy@catalog.invalid'.replace('catalog.invalid', await files.evaluate(() => document.getElementById('server-account').textContent.split('@')[1])));
  assert.equal(await files.locator('#mode').textContent(), 'Upload and download');
  assert(await files.locator('#readonly-note').isHidden(), 'the download-only note shows on a full server');
  // No mark chosen yet: the plain server tile.
  assert.equal(await files.locator('#server-tile .files-tile-glyph').count(), 1, 'the plain tile is missing');
  assert.equal(await files.locator('#disconnect').isEnabled(), true, 'Disconnect is not ready');
  const row = name => files.locator('#rows tr').filter({ has: files.locator('.name-line, .name-open', { hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`) }) });
  await row('docs').waitFor(); await row('notes.txt').waitFor();
  // A name with a direction character shows it as a mark, never as text that turns.
  const tricky = files.locator('#rows tr', { has: files.locator('.ctl', { hasText: 'U+202E' }) });
  assert.equal(await tricky.count(), 1, 'the hidden character is not shown');
  assert.equal(await tricky.locator('.name-line').evaluate(el => [...el.textContent].some(c => c === '‮')), false, 'the hidden character reached the text');
  // A name that is not text is listed with no action.
  const unreadable = files.locator('#rows tr', { has: files.locator('.name-unreadable') });
  assert.equal(await unreadable.count(), 1);
  assert.equal(await unreadable.locator('button').count(), 0, 'an unreadable name offers an action');
  assert.equal(await unreadable.locator('input[type=checkbox]').isDisabled(), true);

  stage = 'moving around';
  // A folder's name under the pointer reads as a link: no lifted face, no
  // glow, no step, and its row tints in the colour a chosen row has.
  await row('docs').locator('.name-open').hover(); await files.waitForTimeout(250);
  assert.deepEqual(await row('docs').locator('.name-open').evaluate(name => { const s = getComputedStyle(name); return [s.boxShadow, s.transform, s.backgroundColor, s.textDecorationLine]; }), ['none', 'none', 'rgba(0, 0, 0, 0)', 'underline'], 'a folder name lifts or glows when pointed at');
  await row('docs').locator('.name-open').click();
  await row('readme.md').waitFor();
  assert.match(await files.locator('#crumbs').textContent(), /docs/);
  await files.keyboard.press('Backspace');
  await row('notes.txt').waitFor();
  await row('docs').focus(); await files.keyboard.press('Enter');
  await row('readme.md').waitFor();
  await files.locator('#crumbs button.crumb-home').click();
  await row('notes.txt').waitFor();

  stage = 'a new folder';
  await files.locator('#new-folder').click(); await files.locator('#name-dialog').waitFor({ state: 'visible' });
  await files.locator('#name-input').fill('a/b'); await files.locator('#name-save').click();
  assert.match(await files.locator('#name-hint').textContent(), /slash/);
  assert(await files.locator('#name-dialog').isVisible(), 'a refused name closed the sheet');
  await files.locator('#name-input').fill('reports'); await files.locator('#name-save').click();
  await row('reports').waitFor();
  await row('reports').locator('.name-open').click();
  await files.waitForFunction(() => document.getElementById('empty').hidden === false);

  stage = 'upload and download';
  const body = 'Hello from the Files page, '.repeat(3000);
  await files.locator('#upload-input').setInputFiles({ name: 'hello.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
  await row('hello.txt').waitFor();
  await files.locator('.transfer[data-state="done"]').first().waitFor();
  const [download] = await Promise.all([files.waitForEvent('download'), row('hello.txt').locator('.act-download').click()]);
  assert.equal(download.suggestedFilename(), 'hello.txt');
  assert.equal(readFileSync(await download.path(), 'utf8'), body, 'the downloaded bytes differ');

  stage = 'replace';
  await files.locator('#upload-input').setInputFiles({ name: 'hello.txt', mimeType: 'text/plain', buffer: Buffer.from('second') });
  await files.locator('#replace-dialog').waitFor({ state: 'visible' });
  await files.locator('#replace-confirm').click();
  await files.waitForFunction(() => document.querySelectorAll('.transfer[data-state="done"]').length >= 3);
  const [again] = await Promise.all([files.waitForEvent('download'), row('hello.txt').locator('.act-download').click()]);
  assert.equal(readFileSync(await again.path(), 'utf8'), 'second', 'the replace did not take');

  stage = 'rename and delete';
  await row('hello.txt').locator('.act-rename').click(); await files.locator('#name-dialog').waitFor({ state: 'visible' });
  await files.locator('#name-input').fill('greeting.txt'); await files.locator('#name-save').click();
  await row('greeting.txt').waitFor();
  assert.equal(await row('hello.txt').count(), 0, 'the old name stayed');
  await row('greeting.txt').locator('.act-delete').click(); await files.locator('#delete-dialog').waitFor({ state: 'visible' });
  await files.locator('#delete-confirm').click();
  await files.waitForFunction(() => document.getElementById('empty').hidden === false);

  stage = 'download only';
  // An end that comes while the folder is scrolled takes the page to its top,
  // where it says why, under the bar that holds the ways on.
  const size = files.viewportSize();
  await files.setViewportSize({ width: size.width, height: 300 });
  await files.evaluate(() => scrollTo(0, document.documentElement.scrollHeight));
  assert(await files.evaluate(() => scrollY > 0), 'the folder did not scroll');
  await fixture('/__fixture/download-only');
  await files.locator('#ended').waitFor({ state: 'visible' });
  await files.waitForFunction(() => scrollY === 0, null, { polling: 100, timeout: 5000 });
  await files.setViewportSize(size);
  assert.match(await files.locator('#notice').textContent(), /changed/, 'the page did not say why it ended');
  await files.reload();
  await files.waitForFunction(() => document.body.dataset.stage === 'ready');
  assert.equal(await files.locator('#mode').textContent(), 'Download only');
  assert(await files.locator('#readonly-note').isVisible(), 'no download-only note');
  for (const id of ['#upload', '#new-folder']) assert(await files.locator(id).isHidden(), `${id} shows on a download-only server`);
  await row('notes.txt').waitFor();
  assert(await row('notes.txt').locator('.act-download').isVisible(), 'no download on a download-only server');
  assert(await row('notes.txt').locator('.act-delete').isHidden(), 'delete shows on a download-only server');
  // The mark chosen since, drawn as the server's cards draw it.
  assert.equal(await files.locator('#server-tile').getAttribute('data-system'), 'debian');
  assert.equal(await files.locator('#server-tile .files-mark').count(), 1, 'the server mark is missing');

  stage = 'disconnect';
  // Disconnect ends this page's session and says so; the way back leads to
  // the Files page, where the folder now says upload is off.
  await files.locator('#disconnect').click();
  await files.locator('#ended').waitFor({ state: 'visible' });
  assert.equal(await files.locator('#notice').textContent(), 'You disconnected.');
  assert.equal(await files.locator('#disconnect').isDisabled(), true);
  // Why it ended is above the folder; Connect again and Back to Files are in
  // the bar, where Disconnect was, and the keyboard is on Connect again.
  assert.equal(await files.locator('.files-bar').locator('#reconnect, a.files-back').count(), 2, 'the ways on are not in the bar');
  assert(await files.locator('#reconnect').isVisible() && await files.locator('a.files-back').isVisible(), 'the ways on do not show');
  assert.equal(await files.locator('#disconnect').boundingBox(), null, 'Disconnect still takes room beside them');
  assert((await files.locator('#ended').boundingBox()).y < (await files.locator('.files-card').boundingBox()).y, 'why it ended is not above the folder');
  // The drawing is there small, on its way home, in place of the red tile.
  const small = await files.evaluate(() => { const o = document.querySelector('#ended .opening'), art = o?.querySelector('.opening-art').getBoundingClientRect(), box = document.getElementById('ended').getBoundingClientRect(), said = document.getElementById('notice').getBoundingClientRect(); return [o?.dataset.state, art?.width > 120 && art.width < 240, art?.top >= box.top && art?.bottom <= box.bottom && art?.right <= said.left, document.querySelector('.files-ended-tile').checkVisibility(), document.documentElement.scrollWidth <= innerWidth]; });
  assert.deepEqual(small, ['closed', true, true, false, true], 'the closed folder does not show its way home');
  assert.equal(await files.evaluate(() => document.activeElement?.id), 'reconnect', 'the keyboard is not on Connect again');
  // The folder stays to be read, greyed: on the sunk paper, dashed, its marks
  // grey, never faded by opacity, and every word on it at 4.5:1 or more
  // against what is behind it, in both schemes.
  const grounds = new Set();
  for (const scheme of ['light', 'dark']) {
    await files.emulateMedia({ colorScheme: scheme }); grounds.add(await files.evaluate(() => getComputedStyle(document.body).backgroundColor));
    const look = await files.locator('.files-card').evaluate(card => {
      const rgb = value => { const m = value.match(/^rgba?\((\d+), (\d+), (\d+)(?:, ([\d.]+))?\)$/) ?? value.match(/^color\(srgb ([\d.]+) ([\d.]+) ([\d.]+)(?: \/ ([\d.]+))?\)$/); if (!m) return null; const scale = value.startsWith('rgb') ? 255 : 1; return { c: [m[1], m[2], m[3]].map(v => +v / scale), a: m[4] === undefined ? 1 : +m[4] }; };
      const light = c => c.map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
      const ground = el => { for (let at = el; at; at = at.parentElement) { const b = rgb(getComputedStyle(at).backgroundColor); if (!b) return null; if (b.a === 1) return b.c; } return null; };
      const low = [], walk = document.createTreeWalker(card, NodeFilter.SHOW_TEXT);
      for (let text; (text = walk.nextNode());) {
        const el = text.parentElement; if (!text.data.trim() || !el.checkVisibility()) continue;
        const ink = rgb(getComputedStyle(el).color), back = ground(el);
        if (!ink || ink.a !== 1 || !back) { low.push(`"${text.data.trim()}" unread colour`); continue; }
        const [x, y] = [light(ink.c), light(back)], ratio = (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
        if (ratio < 4.5) low.push(`"${text.data.trim()}" ${ratio.toFixed(2)}`);
      }
      const style = getComputedStyle(card), sunk = getComputedStyle(document.body).getPropertyValue('--paper-sunk').trim();
      const probe = document.createElement('i'); probe.style.color = sunk; document.body.append(probe); const sunkRGB = getComputedStyle(probe).color; probe.remove();
      return { low, opacity: style.opacity, dashed: style.borderTopStyle, sunk: style.backgroundColor === sunkRGB, grey: [...card.querySelectorAll('svg')].every(svg => getComputedStyle(svg).filter === 'grayscale(1)') };
    });
    assert.deepEqual(look.low, [], `${scheme}: words on the ended folder read below 4.5:1`);
    assert.deepEqual([look.opacity, look.dashed, look.sunk, look.grey], ['1', 'dashed', true, true], `${scheme}: the ended folder is not greyed as it should be`);
  }
  assert.equal(grounds.size, 2, 'the page did not change scheme');
  await files.emulateMedia({ colorScheme: null });
  // Below a wide window the way back keeps its arrow, and the name its room.
  await files.setViewportSize({ width: 900, height: size.height });
  assert(await files.locator('a.files-back span').isHidden(), 'the way back keeps its words in a narrower window');
  assert(await files.locator('#server-name').evaluate(name => name.scrollWidth <= name.clientWidth), 'the server name is cut');
  await files.setViewportSize(size);
  assert.equal(await files.locator('a.files-back').getAttribute('href'), '/files');
  await files.locator('a.files-back').click(); await files.waitForURL(config.Origin + '/files');
  await files.locator(`.drive-card[data-account="${account}"]`).waitFor();
  assert.deepEqual(await files.locator('.drive-card .drive-rights li').allTextContents(), ['Download files', 'Upload is off on this server']);
  assert.equal(await files.locator('.drive-card .drive-arrow').count(), 1, 'the folder shows an upload arrow on a download-only server');

  stage = 'block and end';
  // ADR 0016. An administrator opens a person's chip on an account: a sheet
  // blocks and unblocks them there, and sets or removes when their access
  // ends. An open Files page ends in the block's own words; the chip, the
  // Files card and Activity show each change.
  await files.goto(config.Origin + `/remote/files/${account}`); await files.waitForFunction(() => document.body.dataset.stage === 'ready');
  await page.bringToFront(); await page.goto(config.Origin + '/servers'); await page.locator('#servers-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('.server-row').first().getByRole('link').first().click(); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  // The server's page shows who signs in as an account; its own page, which
  // the card's Edit opens, changes it (ADR 0018).
  const deployCard = page.locator('.server-account', { hasText: 'deploy' });
  assert.equal(await deployCard.locator('button.person-chip').count(), 0, 'a chip on the server page opened a sheet');
  await deployCard.getByRole('link', { name: 'Edit', exact: true }).click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  const chip = page.locator('#account-who button.person-chip');
  assert.equal(await chip.count(), 1);
  assert.equal(await page.locator('#account-who .chips-label').textContent(), 'Choose a name to block them or set an end date.');
  await chip.click(); await page.locator('#term-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#term-title').textContent(), 'alice (you) on deploy');
  assert.equal(await page.locator('#term-block-state').textContent(), 'Can connect');
  assert.equal(await page.locator('#term-until-state').textContent(), 'No end set');
  assert(await page.locator('#term-clear').isHidden(), 'Remove end shows with no end');
  await page.locator('#term-block').click(); await page.locator('#term-block-state').filter({ hasText: /^Blocked$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#term-block').textContent(), 'Unblock');
  assert.match(await page.locator('#term-dialog .dialog-notice').textContent(), /is blocked on deploy\. Their sessions through it ended\.$/);
  assert.equal(await chip.getAttribute('data-term'), 'blocked');
  assert.equal(await chip.locator('.chip-term').textContent(), 'blocked');
  await files.locator('#ended').waitFor({ state: 'visible' });
  assert.equal(await files.locator('#notice').textContent(), 'An administrator blocked your access to this server.');
  await page.locator('#term-cancel').click();
  // The Files card says so, and opens nothing.
  await page.locator('.rail-item[data-page=files]').click(); await page.waitForURL(config.Origin + '/files'); await settled();
  const blocked = page.locator(`.drive-card[data-account="${account}"]`);
  await blocked.waitFor(); assert.equal(await blocked.getAttribute('data-access'), 'blocked');
  assert.equal(await blocked.locator('.trust-state').textContent(), 'Blocked');
  assert.equal(await blocked.locator('a.drive-open').count(), 0, 'a blocked folder opens');
  await page.goBack(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  await chip.click(); await page.locator('#term-dialog').waitFor({ state: 'visible' });
  await page.locator('#term-block').click(); await page.locator('#term-block-state').filter({ hasText: 'Can connect' }).waitFor(); await settled();
  assert.equal(await chip.getAttribute('data-term'), null);
  // Files opened again, with no end set. That it shows no clock then is
  // proved where a read can be waited for: a terminal's title comes from the
  // same read (owned-browser-test.mjs), and below, once the end is removed.
  await files.goto(config.Origin + `/remote/files/${account}`); await files.waitForFunction(() => document.body.dataset.stage === 'ready');
  const ends = files.locator('#session-ends'), reread = () => files.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  // A quick choice fills the field, and Set end sends it.
  await page.locator('#term-presets button', { hasText: 'In 7 days' }).click();
  assert.match(await page.locator('#term-until').inputValue(), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
  await page.locator('#term-set').click(); await page.locator('#term-until-state').filter({ hasText: /^Until / }).waitFor(); await settled();
  assert.equal(await page.locator('#term-set').textContent(), 'Change end');
  assert.match(await chip.locator('.chip-term').textContent(), /^until \d{1,2} [A-Z][a-z]{2}$/);

  stage = 'the end on an open page';
  // ADR 0016, 2026-12-03. The open Files page learns of the end on its next
  // read, says so, and shows it on its bar: the day, with the whole moment in
  // its title, and nothing before the tab's title yet.
  await files.bringToFront(); await reread();
  const day = '[A-Z][a-z]{2} \\d{1,2} [A-Z][a-z]{2}(?: \\d{4})?';
  await files.locator('#message').filter({ hasText: new RegExp(`^An administrator set an end to your access to this server: ${day}, \\d{2}:\\d{2}\\.$`) }).waitFor();
  assert.equal(await ends.getAttribute('data-phase'), 'until');
  const words = ends.locator('.session-ends-text'), short = ends.locator('.session-ends-short');
  assert.match(await words.textContent(), new RegExp(`^Until ${day}$`));
  assert.match(await short.textContent(), /^\d{1,2} [A-Z][a-z]{2}(?: \d{4})?$/);
  assert.match(await ends.getAttribute('title'), new RegExp(`^Your access to this server ends ${day}, \\d{2}:\\d{2}, as an administrator set\\.$`));
  assert.match(await files.title(), /^Keybash · Files · /);
  // The rest counts in the gateway's time: its answers here say an hour
  // earlier than this browser's clock, and the account's end moves with them.
  // A page counting by this browser's clock would say the end has come.
  let shift = 0;
  await files.route(config.Origin + '/api/access', async route => {
    // This answer comes through Node, which does not know the browser's map.
    const response = await route.fetch({ url: `https://${config.Address}/api/access`, headers: { ...route.request().headers(), host: 'keybash.test' } }), rows = await response.json(), date = Date.parse(response.headers().date) - 3600e3;
    for (const row of rows) if (row.account === account) { if (shift) row.until = Math.floor(date / 1000) + shift; else delete row.until; }
    await route.fulfill({ response, headers: { ...response.headers(), date: new Date(date).toUTCString() }, body: JSON.stringify(rows) });
  });
  shift = 9 * 60 + 30; await reread();
  await files.locator('#message').filter({ hasText: new RegExp(`^An administrator moved the end of your access to this server to (?:${day}, )?\\d{2}:\\d{2}\\. Save your work\\.$`) }).waitFor();
  assert.equal(await ends.getAttribute('data-phase'), 'soon');
  assert.equal(await words.textContent(), 'Ends in 10 min');
  assert.equal(await short.textContent(), '10 min');
  assert.match(await files.title(), /^10 min left · Keybash · Files · /);
  // Moving around keeps the word: it is not what an operation did.
  await row('docs').locator('.name-open').click(); await row('readme.md').waitFor();
  assert.match(await files.locator('#message').textContent(), /^An administrator moved the end of your access to this server to .+\. Save your work\.$/, 'moving around wiped the word');
  await files.keyboard.press('Backspace'); await row('docs').waitFor();
  // The last minute is said once, and counted by the second.
  shift = 64; await reread();
  await files.locator('#message').filter({ hasText: /^Your access to this server ends in under a minute\.$/ }).waitFor({ timeout: 15000 });
  assert.equal(await ends.getAttribute('data-phase'), 'last');
  assert.match(await words.textContent(), /^Ends in [1-5]?\d s$/);
  assert.match(await short.textContent(), /^[1-5]?\d s$/);
  assert.match(await files.title(), /^1 min left · /);
  // Removed: said, and the clock and the title's lead go.
  shift = 0; await reread();
  await files.locator('#message').filter({ hasText: /^An administrator removed the end of your access to this server\.$/ }).waitFor();
  assert(await ends.isHidden(), 'the clock stayed with no end');
  assert.match(await files.title(), /^Keybash · Files · /);
  // The page's ending says why, and a word from before it goes.
  await files.locator('#disconnect').click(); await files.locator('#ended').waitFor({ state: 'visible' });
  assert(await files.locator('#message').isHidden(), 'a word on the end outlived the session');
  await files.unroute(config.Origin + '/api/access');
  await page.bringToFront();
  await page.locator('#term-clear').click(); await page.locator('#term-until-state').filter({ hasText: 'No end set' }).waitFor(); await settled();
  assert.equal(await chip.locator('.chip-term').count(), 0, 'the chip keeps a removed end');
  await page.locator('#term-cancel').click();
  // Each change is in the record, in plain words.
  await page.goto(config.Origin + '/activity'); await page.locator('.activity-entry').first().waitFor(); await settled();
  const sentences = await page.locator('.activity-sentence').allTextContents();
  for (const text of ['alice blocked alice on deploy', 'alice unblocked alice on deploy', 'alice removed the end of alice’s access to deploy']) {
    assert(sentences.some(line => line.startsWith(text)), `not in the record: ${text}`);
  }
  assert(sentences.some(line => /^alice let alice use deploy on .+ until [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}, \d{2}:\d{2}$/.test(line)), 'the end set is not in the record');
  assert(sentences.some(line => /Files page on deploy on .+, when an administrator blocked them on it$/.test(line)), 'the Files page ending is not in the record');

  stage = 'a failed first load';
  // A first load that fails says so, and still sets the next poll: the page
  // comes back by itself, with no reload.
  await page.route(config.Origin + '/api/access', route => route.fulfill({ status: 503, body: '' }));
  await page.goto(config.Origin + '/files'); await settled();
  await page.locator('#notice').filter({ hasText: /./ }).waitFor();
  assert.equal(await page.locator('.drive-card').count(), 0);
  await page.unroute(config.Origin + '/api/access');
  await page.locator(`.drive-card[data-account="${account}"]`).waitFor({ timeout: 40000 });

  stage = 'folders';
  // ADR 0017 through the gateway: New folder, a name taken in another case
  // refused in words, the server moved in from its page, Your servers and
  // the Servers page grouped, a rename, and the folder deleted with its
  // server back in none; each in Activity.
  await page.goto(config.Origin + '/servers'); await page.locator('#servers-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#new-folder').click(); await page.locator('#folder-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#folder-submit').textContent(), 'Make folder');
  await page.locator('#folder-name').fill('Production'); await page.locator('#folder-submit').click();
  await page.locator('#servers .folder-name', { hasText: 'Production' }).waitFor(); await settled();
  assert.equal(await page.locator('#servers .folder', { hasText: 'Production' }).locator('.folder-count').textContent(), 'empty');
  await page.locator('#new-folder').click(); await page.locator('#folder-name').fill('production'); await page.locator('#folder-submit').click();
  await page.locator('#folder-dialog .dialog-notice').filter({ hasText: /already has that name/ }).waitFor(); await settled();
  await page.locator('#folder-cancel').click();
  await page.locator('#servers .folder', { hasText: 'Other servers' }).locator('.server-row').first().getByRole('link').first().click();
  await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#server-folder-now').textContent(), 'None');
  await page.locator('#server-folder').click(); await page.locator('#folder-move-dialog').waitFor({ state: 'visible' });
  await page.locator('#folder-choices label', { hasText: 'Production' }).click(); await page.locator('#folder-move-submit').click();
  await page.locator('#server-folder-now').filter({ hasText: 'Production' }).waitFor(); await settled();
  assert.equal(await page.locator('#server-folder').textContent(), 'Change');
  await page.goto(config.Origin + '/'); await settled(); await page.locator('#access .folder-name', { hasText: 'Production' }).waitFor();
  await page.goto(config.Origin + '/servers'); await page.locator('#servers-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#servers .folder', { hasText: 'Production' }).getByRole('button', { name: 'Rename Production', exact: true }).click();
  await page.locator('#folder-dialog').waitFor({ state: 'visible' }); assert.equal(await page.locator('#folder-name').inputValue(), 'Production');
  await page.locator('#folder-name').fill('Live'); await page.locator('#folder-submit').click();
  await page.locator('#servers .folder-name', { hasText: 'Live' }).waitFor(); await settled();
  await page.locator('#servers .folder', { hasText: 'Live' }).getByRole('button', { name: 'Delete Live', exact: true }).click(); await page.locator('#delete-dialog').waitFor();
  assert.equal(await page.locator('#delete-title').textContent(), 'Delete this folder?');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^Deleted Live\./ }).waitFor(); await settled();
  assert.equal(await page.locator('#servers .folder').count(), 0, 'with no folders the list is still grouped');
  await page.goto(config.Origin + '/activity'); await page.locator('.activity-entry').first().waitFor(); await settled();
  const folderLines = await page.locator('.activity-sentence').allTextContents();
  for (const text of ['alice made the folder Production', 'alice renamed the folder Production to Live', 'alice deleted the folder Live: its servers moved out of it']) assert(folderLines.includes(text), `not in the record: ${text}`);
  assert(folderLines.some(line => /^alice moved .+ into the folder Production$/.test(line)), 'the move is not in the record');

  assert.deepEqual(errors, []); assert.deepEqual(external, []);
  console.log('Files page browser: the Files page, the card, hidden and unreadable names, a quiet folder name, moving around, a refused name, a new folder, upload and download, replace, rename, delete, download only with the server mark, and disconnect passed');
} catch (error) {
  console.log('Files browser stage:', stage, error.code === 'ERR_ASSERTION' ? error.message : error.message?.split('\n')[0] ?? error.name);
  if (process.env.KEYBASH_FILES_SCREENSHOT) await (files ?? page).screenshot({ path: process.env.KEYBASH_FILES_SCREENSHOT });
  throw new Error('files page browser checks failed');
} finally { await context.close(); await browser.close(); }
