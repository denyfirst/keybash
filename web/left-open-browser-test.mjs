// Pages left open: what a sheet, an answer on its way and a whole page do
// after the person, another administrator or the next person has moved on.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { withKey } from './page-key-check.mjs';
const config = JSON.parse(readFileSync(0, 'utf8'));
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
context.setDefaultTimeout(15000);
const errors = []; let stage = '';
context.on('page', page => page.on('pageerror', error => errors.push(error.message)));
const settled = page => page.waitForFunction(() => !document.body.hasAttribute('data-busy') && 'loaded' in document.body.dataset);
const heading = (page, text) => page.waitForFunction(text => document.getElementById('heading').textContent === text && !document.body.hasAttribute('data-busy'), text);
const open = async path => { const page = await context.newPage(); await page.goto(config.Origin + path); await settled(page); return page; };
async function signIn(page, username, password, code) {
  await page.locator('#signin').waitFor({ state: 'visible' }); await page.waitForFunction(() => !document.body.hasAttribute('data-busy'));
  await page.locator('#username').fill(username); await page.locator('#password').fill(password); await page.locator('#signin button[type=submit]').click();
  await page.waitForURL(config.Origin + '/'); await page.locator('#challenge').waitFor({ state: 'visible' }); await settled(page);
  await page.locator('#challenge .code-switch').click(); await page.locator('#factor-code').fill(code); await page.locator('#factor button[type=submit]').click();
  await page.locator('#vault').waitFor({ state: 'visible' }); await settled(page);
}
const json = async (page, path) => (await page.request.get(config.Origin + path, { headers: await withKey(page) })).json();
const change = async (page, path, data) => {
  const { csrf } = await json(page, '/api/session');
  const answer = await page.request.post(config.Origin + path, { headers: await withKey(page, { Origin: config.Origin, 'Content-Type': 'application/json', 'X-Keybash-CSRF': csrf }), data });
  assert(answer.ok(), `${path} answered ${answer.status()}`);
};
const serverNow = async (page, name) => (await json(page, '/api/servers')).servers.find(server => server.name === name);
// One request held on its way until the test lets it go.
async function hold(page, path) {
  let arrived, letGo;
  const seen = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { letGo = resolve; });
  await page.route(config.Origin + path, async route => { arrived(); await gate; await route.continue(); }, { times: 1 });
  return { seen, letGo };
}
const notice = (page, within) => page.locator(`${within} .dialog-notice`);
try {
  stage = 'signing in';
  const page = await open('/login').catch(() => context.pages()[0]);
  await signIn(page, 'alice', config.Password, config.Codes[0]);

  stage = 'back with a sheet open';
  await page.goto(`${config.Origin}/servers/${config.Servers.Alpha}`); await heading(page, 'Alpha');
  await page.locator('.rail-item[data-page=servers]').click(); await heading(page, 'Servers');
  await page.locator('#servers a', { hasText: 'Bravo' }).first().click(); await heading(page, 'Bravo');
  await page.locator('#server-files').click();
  assert.equal(await page.locator('#files-title').textContent(), 'File transfer on Bravo');
  await page.locator('label', { has: page.locator('input[name=files-mode][value=both]') }).click();
  await page.goBack(); await heading(page, 'Servers');
  await page.locator('#files-dialog').waitFor({ state: 'hidden' });
  await page.goBack(); await heading(page, 'Alpha');
  assert.equal(await page.locator('dialog[open]').count(), 0, 'a sheet stayed over another page');
  for (const name of ['Alpha', 'Bravo']) assert(!['both', 'download'].includes((await serverNow(page, name)).files), `file transfer was opened on ${name}`);

  stage = 'back while the code is asked for';
  await page.goForward(); await heading(page, 'Servers'); await page.goForward(); await heading(page, 'Bravo');
  const path = `/api/servers/${config.Servers.Bravo}/files`; let sent = 0;
  await page.route(config.Origin + path, route => { sent++; return route.fulfill({ status: 428, body: '' }); });
  await page.locator('#server-files').click(); await page.locator('label', { has: page.locator('input[name=files-mode][value=both]') }).click(); await page.locator('#files-form button[type=submit]').click();
  await page.locator('#stepup-dialog').waitFor({ state: 'visible' });
  await page.goBack(); await heading(page, 'Servers');
  assert.equal(await page.locator('dialog[open]').count(), 0, 'the code is still asked for');
  assert.equal(await page.locator('#notice').textContent(), '', 'the page left says something of the one before');
  await page.unroute(config.Origin + path); assert.equal(sent, 1, 'the change was sent again');
  // The page works on: the same sheet, saved, reaches the server it names.
  await page.goForward(); await heading(page, 'Bravo'); await page.locator('#server-files').click();
  await page.locator('label', { has: page.locator('input[name=files-mode][value=both]') }).click(); await page.locator('#files-form button[type=submit]').click();
  await page.locator('#files-dialog').waitFor({ state: 'hidden' }); await settled(page);
  assert.equal((await serverNow(page, 'Bravo')).files, 'both'); assert.notEqual((await serverNow(page, 'Alpha')).files, 'both');

  stage = 'adding: an identity read for another address';
  const same = page.locator('#server-same'), print = page.locator('#server-print'), submit = page.locator('#server-submit');
  await page.locator('.rail-item[data-page=servers]').click(); await heading(page, 'Servers'); await page.locator('#add-server').click();
  await page.locator('#server-name').fill('New\u00ad  box \u2764\ufe0f'); await page.locator('#server-address').fill('10.20.0.40');
  let held = await hold(page, '/api/servers/scan');
  await submit.click(); await held.seen; await page.locator('#server-address').fill('10.20.0.41'); held.letGo();
  await notice(page, '#server-dialog').filter({ hasText: /^The address changed while the server was read, so what it answered was dropped\. Press the button again\.$/ }).waitFor(); await settled(page);
  assert(await page.locator('#server-check').isHidden(), 'the key of the address before is offered for comparison');
  await submit.click(); await page.locator('#server-check').waitFor({ state: 'visible' }); await settled(page);
  assert.equal(await print.textContent(), config.Prints['10.20.0.41']); assert.equal(await same.isChecked(), false);
  await same.check();
  // An address that changes with no typing, as a filling helper does it.
  await page.locator('#server-address').evaluate(field => { field.value = '10.20.0.40'; });
  await submit.click(); await page.waitForFunction(print => document.getElementById('server-print').textContent === print, config.Prints['10.20.0.40']); await settled(page);
  assert.equal(await same.isChecked(), false, 'the tick for another key stays');
  await submit.click(); await notice(page, '#server-dialog').filter({ hasText: /^Compare the fingerprint/ }).waitFor(); await settled(page);
  assert.equal(await serverNow(page, 'New box ❤'), undefined, 'a key nobody compared was pinned');
  await same.check(); await submit.click(); await heading(page, 'New box ❤');
  assert.equal((await serverNow(page, 'New box ❤')).fingerprint, config.Prints['10.20.0.40']);
  await page.locator('dialog[open]').waitFor(); await page.keyboard.press('Escape'); await page.locator('dialog[open]').waitFor({ state: 'hidden' });

  stage = 'moving: an identity read for another address';
  await page.goto(`${config.Origin}/servers/${config.Servers.Alpha}`); await heading(page, 'Alpha');
  const pinned = (await serverNow(page, 'Alpha')).fingerprint, move = page.locator('#edit-submit'), moved = page.locator('#edit-same');
  await page.locator('#server-edit').click(); await page.locator('#edit-address').fill('10.20.0.50');
  held = await hold(page, `/api/servers/${config.Servers.Alpha}/address-scan`);
  await move.click(); await held.seen; await page.locator('#edit-address').fill('10.20.0.51'); held.letGo();
  await notice(page, '#edit-dialog').filter({ hasText: /^The address changed while the server was read/ }).waitFor(); await settled(page);
  assert(await page.locator('#edit-check').isHidden(), 'the key of the address before is offered for comparison');
  await move.click(); await page.locator('#edit-check').waitFor({ state: 'visible' }); await settled(page);
  assert.equal(await page.locator('#edit-print').textContent(), config.Prints['10.20.0.51']); await moved.check();
  await page.locator('#edit-address').evaluate(field => { field.value = '10.20.0.50'; });
  await move.click(); await page.waitForFunction(print => document.getElementById('edit-print').textContent === print, config.Prints['10.20.0.50']); await settled(page);
  assert.equal(await moved.isChecked(), false, 'the tick for another key stays');
  await page.locator('#edit-cancel').click(); await page.locator('#edit-dialog').waitFor({ state: 'hidden' });
  assert.equal((await serverNow(page, 'Alpha')).fingerprint, pinned);

  stage = 'a rule changed by another administrator meanwhile';
  const deploy = `/api/accounts/${config.Accounts.deploy}`, rule = async () => (await json(page, '/api/servers')).accounts.find(account => account.id === config.Accounts.deploy);
  await change(page, `${deploy}/approval-require`, { person: config.Bob });
  const requests = await context.newPage(); await requests.clock.install(); await requests.goto(config.Origin + '/requests'); await settled(requests);
  held = await hold(requests, '/api/requests'); await requests.clock.runFor(31000); await held.seen;
  await requests.locator('#requests-rules button', { hasText: 'bob' }).first().click(); await requests.locator('#rule-dialog').waitFor({ state: 'visible' });
  await change(page, `${deploy}/approval-require`, { person: config.Alice });
  const read = requests.waitForResponse(response => new URL(response.url()).pathname === '/api/servers'); held.letGo(); await (await read).finished();
  await requests.waitForFunction(() => document.getElementById('requests-rules').textContent.includes('alice'));
  await requests.locator('#rule-times label', { hasText: '1 hour' }).first().click(); await requests.locator('#rule-form button[type=submit]').click();
  await requests.locator('#rule-dialog').waitFor({ state: 'hidden' }); await settled(requests);
  const now = await rule();
  assert.equal(now.longest, 3600); assert.deepEqual([...now.needs_approval].sort(), [config.Alice, config.Bob].sort(), 'saving took back what another administrator did');
  await requests.close();

  stage = 'new recovery codes in another tab';
  // They give the same person a new session. No tab of theirs starts over.
  const invites = await open('/users'), typing = await open('/servers'), asks = await open('/account'), mine = await open('/users');
  for (const tab of [invites, typing, asks, mine]) await tab.evaluate(() => { window.kept = true; });
  await invites.locator('#invite-person').click(); await invites.locator('#invite-name').fill('carol'); await invites.locator('#invite-form button[type=submit]').click();
  await invites.locator('#code-dialog').waitFor({ state: 'visible' }); await settled(invites);
  const invited = await invites.locator('#person-code').textContent(); assert(invited.length > 20, 'no code for the invite');
  await typing.locator('#add-server').click(); await typing.locator('#server-name').fill('Half typed');
  await mine.locator('.rail-item[data-page=account]').click(); await mine.waitForURL(config.Origin + '/account'); await settled(mine);
  // However lately they signed in, it asks for a proof of its own.
  await mine.locator('#regenerate-recovery').click(); await mine.locator('#stepup-dialog').waitFor({ state: 'visible' });
  assert.equal(await mine.locator('#stepup-lasts').textContent(), 'Changes like this one ask every time.');
  await mine.locator('#stepup-dialog .code-switch').click(); await mine.locator('#stepup-code').fill(config.Codes[1]); await mine.locator('#stepup-submit').click();
  await mine.locator('#recovery').waitFor({ state: 'visible' }); await settled(mine);
  const saved = await mine.locator('#recovery-codes').inputValue(); assert.equal(saved.split('\n').length, 10);
  // The old codes are gone, so nothing takes these away before they are saved:
  // not the menu, not Back, and not a change made meanwhile.
  const first = () => mine.locator('#notice').filter({ hasText: /^Save your recovery codes first\. They are not shown again\.$/ }).waitFor();
  const there = async after => { assert.equal(await mine.locator('#recovery-codes').inputValue(), saved, `the codes were gone after ${after}`); assert(await mine.locator('#recovery').isVisible()); };
  await mine.locator('.rail-item[data-page=servers]').click(); await first(); await there('the menu'); assert.equal(new URL(mine.url()).pathname, '/account');
  const look = mine.waitForResponse(response => new URL(response.url()).pathname === '/api/preferences');
  await mine.locator('.topbar .scheme-option:has(input[value=light])').click(); assert.equal((await look).status(), 204, 'the page knows its new session'); await settled(mine); await there('a change');
  await mine.goBack(); await first(); await there('Back');
  // Coming back to a tab, and a question asked with the word of the old session.
  for (const tab of [invites, typing]) {
    const asked = tab.waitForResponse(response => new URL(response.url()).pathname === '/api/session');
    await tab.evaluate(() => { document.dispatchEvent(new Event('visibilitychange')); }); await (await asked).finished(); await settled(tab);
  }
  assert.equal(await invites.locator('#person-code').textContent(), invited, 'the invite\'s code is gone'); assert(await invites.locator('#code-dialog').isVisible());
  assert.equal(await typing.locator('#server-name').inputValue(), 'Half typed'); assert(await typing.locator('#server-dialog').isVisible());
  await asks.locator('.rail-item[data-page=servers]').click(); await heading(asks, 'Servers'); assert.match(await asks.locator('#servers').textContent(), /Alpha/);
  await mine.locator('#saved-recovery').click(); await mine.locator('#vault').waitFor({ state: 'visible' }); await settled(mine); assert.equal(await mine.locator('#recovery-codes').inputValue(), '');
  for (const tab of [invites, typing, asks, mine]) { assert(await tab.evaluate(() => window.kept === true), 'a tab of the same person started over'); await tab.close(); }

  stage = 'somebody else signs in in another tab';
  const cards = await open('/'), list = await open('/servers'), account = await open('/account'), quiet = await context.newPage();
  await quiet.clock.install(); await quiet.goto(config.Origin + '/account'); await settled(quiet);
  assert.match(await cards.locator('#access').textContent(), /Alpha/);
  await page.locator('#logout').click(); await page.waitForURL(config.Origin + '/login'); await signIn(page, 'bob', config.BobPassword, config.BobCodes[0]);
  // A page asks its next question: nothing of his is answered to hers.
  const answers = []; cards.on('response', response => { const url = new URL(response.url()); if (url.pathname.startsWith('/api/')) answers.push([url.pathname, response.status()]); });
  const his = async old => {
    await old.waitForFunction(() => document.getElementById('account-name')?.textContent === 'bob' && document.body.dataset.stage === 'ready' && !document.body.hasAttribute('data-busy'));
    assert.equal(new URL(old.url()).pathname, '/'); assert.match(await old.locator('#access').textContent(), /Bravo/);
    assert.doesNotMatch(await old.locator('body').textContent(), /alice|Alpha.*10\.20\.0\.7/);
  };
  // Its word that it is in use, a change, is kept from the server here.
  await cards.route(config.Origin + '/api/session/use', route => route.abort());
  await cards.locator('.rail-item[data-page=files]').click(); await his(cards);
  assert(answers.some(([path, status]) => path !== '/api/session' && status === 401), 'her page asked nothing of the server');
  // A change is refused, and says the same.
  assert(!(await account.locator('body').textContent()).includes('bob'));
  await account.locator('.topbar .scheme-option:has(input[value=dark])').click(); await his(account);
  // Coming back to a tab is enough.
  assert.match(await list.locator('#servers').textContent(), /Alpha/);
  await list.evaluate(() => { document.dispatchEvent(new Event('visibilitychange')); }); await his(list);
  // And a page that stays in sight finds out by itself, within half a minute.
  await quiet.clock.runFor(31000); await his(quiet);

  assert.deepEqual(errors, []);
  console.log('Pages left open: back with a sheet and with the code asked for, a key read for another address, a rule changed meanwhile, new codes in another tab, and another person in another tab passed');
} catch (error) { console.log(stage + ':', error.code === 'ERR_ASSERTION' ? error.message : `${error.name} ${String(error.message).split('\n')[0]}`, 'at line', (error.stack ?? '').match(/left-open-browser-test\.mjs:(\d+)/)?.[1] ?? '?'); throw new Error('browser left-open page checks failed'); }
finally { await browser.close(); }
