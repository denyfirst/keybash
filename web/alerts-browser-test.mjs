import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { withKey } from './page-key-check.mjs';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
// The Alerts page (ADR 0024, part 3): Telegram and e-mail set up through
// their sheets, tests delivered and refused, the mark on the menu, a group
// turned off, a channel turned off, each change with a code of its own, and
// Just me. No secret ever comes back to the page.
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1000 } });
const page = await context.newPage(); const errors = [], external = [], leaks = [];
let seconds = config.Unix;
page.on('pageerror', error => errors.push(error.message));
context.on('request', request => {
  const url = request.url();
  if (/^(https?|wss?):/.test(url) && !url.startsWith(config.Origin + '/')) external.push(url);
  if ([config.Token, config.MailPassword].some(secret => url.includes(secret) || url.includes(encodeURIComponent(secret)))) leaks.push('a secret in an address');
});
// Every answer the page reads is checked for the two secrets.
page.on('response', async response => {
  if (!response.url().startsWith(config.Origin + '/api/')) return;
  const body = await response.text().catch(() => '');
  if (body.includes(config.Token) || body.includes(config.MailPassword) || body.includes('AAHsynthetic')) leaks.push(`a secret in ${new URL(response.url()).pathname}`);
});
function otp(counter = Math.floor(seconds / 30), seed) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function fixture(action) { const response = await page.request.post(config.Origin + '/__fixture/' + action, { headers: { 'X-Fixture-Control': config.Control } }); assert.equal(response.status(), 200, action); seconds = (await response.json()).Unix; }
async function settled() { await page.waitForFunction(() => !document.getElementById('logout')?.disabled && !document.body.hasAttribute('data-busy')); }
async function session() { return (await page.request.get(config.Origin + '/api/session', { headers: await withKey(page) })).json(); }
async function api(path, data, method = 'POST') {
  const state = await session();
  return page.request.fetch(config.Origin + path, { method, headers: await withKey(page, { Origin: config.Origin, 'X-Keybash-CSRF': state.csrf, 'Content-Type': 'application/json' }), data: JSON.stringify(data) });
}
// A code is typed for each change once a channel is set up: the dialog says
// that the next one asks again.
async function code() { await fixture('code'); return otp(undefined, seed); }
async function confirmed() {
  await page.locator('#stepup-dialog').waitFor({ state: 'visible' });
  assert.equal(await text('stepup-lasts'), 'Each change of the alerts asks again.');
  await page.keyboard.type(await code()); await page.locator('#stepup-dialog').waitFor({ state: 'hidden' });
}
const menu = () => page.locator('.rail-item:visible').evaluateAll(items => items.map(item => item.dataset.page));
const text = async id => (await page.locator('#' + id).textContent()).trim();
const noticeIs = async words => { await page.locator('#notice').filter({ hasText: words }).waitFor(); };
const shot = async name => { if (config.Screenshots) await page.screenshot({ path: `${config.Screenshots}/${name}.png`, fullPage: true }); };
let stage = 'setup', seed = '';
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(undefined, seed)); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click();
  await page.locator('#choose').waitFor({ state: 'visible' }); await settled();
  await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();

  stage = 'the page';
  // Alerts sits between Backups and Installation, with no mark yet.
  const pages = await menu();
  assert.equal(pages.indexOf('alerts'), pages.indexOf('backups') + 1, `Alerts is not after Backups: ${pages}`);
  assert.equal(pages.indexOf('installation'), pages.indexOf('alerts') + 1);
  assert(!(await page.locator('#rail-alerts').isVisible()), 'a mark before any send');
  await page.locator('.rail-item[data-page=alerts]').click(); await page.waitForURL(config.Origin + '/alerts'); await settled();
  await page.locator('#alerts-panel').waitFor({ state: 'visible' });
  assert.equal(await text('heading'), 'Alerts'); assert.equal(await page.title(), 'Keybash · Alerts');
  assert.match(await page.locator('#guide').getAttribute('href'), /GUIDE\.md#alerts$/);
  assert(!(await page.locator('#alerts-unavailable').isVisible()), 'a copy with a sender said it has none');
  for (const channel of ['telegram', 'mail']) {
    assert.equal(await text(`${channel}-pill`), 'Off'); assert.equal(await text(`${channel}-set`), 'Set up');
    assert(!(await page.locator(`#${channel}-test`).isVisible()) && !(await page.locator(`#${channel}-off`).isVisible()), `${channel} offers a test or Turn off before it is set up`);
  }
  for (const group of ['security', 'requests', 'health']) assert(await page.locator(`#group-${group}`).isChecked(), `${group} is not on from the start`);
  assert(await page.locator('#group-requests-row').isVisible(), 'a team does not see the Requests group');
  assert(await page.locator('#alert-sends-empty').isVisible());
  assert.equal(await page.locator('#alert-example').textContent(), `Keybash (127.0.0.1): a request for access waits for an answer. 2 since 14:02.\nOpen: ${config.Origin}/requests`);
  // The cards stand side by side on a wide screen.
  const tops = await page.locator('.alert-channel').evaluateAll(cards => cards.map(card => card.getBoundingClientRect().top));
  assert.equal(tops[0], tops[1], 'the channels are not side by side');
  await shot('alerts-empty');

  stage = 'telegram';
  // A token is needed the first time; one Telegram would not take is refused
  // in words, in the sheet, and nothing is saved.
  await page.locator('#telegram-set').click(); await page.locator('#telegram-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.evaluate(() => document.activeElement.id), 'telegram-chat');
  assert(await page.locator('#telegram-token').evaluate(input => input.required), 'the first token is not asked for');
  await page.locator('#telegram-chat').fill('-1001234567890'); await page.locator('#telegram-token').fill('not a token');
  await page.locator('#telegram-submit').click();
  await page.locator('#telegram-dialog .dialog-notice').filter({ hasText: 'Telegram would not take that.' }).waitFor();
  assert.equal(await page.locator('#telegram-token').inputValue(), '', 'a refused token stayed in the field');
  assert.equal((await (await api('/api/alerts', undefined, 'GET')).json()).telegram, null, 'a refused channel was saved');
  await page.locator('#telegram-token').fill(` ${config.Token} `); await page.locator('#telegram-submit').click();
  await page.locator('#telegram-dialog').waitFor({ state: 'hidden' }); await settled();
  await noticeIs('Saved: alerts go to Telegram. Alerts start from now: nothing that happened before is sent. Send a test to check it.');
  assert.equal(await text('telegram-pill'), 'On'); assert.equal(await page.locator('#telegram-pill').getAttribute('data-state'), 'current');
  assert.equal(await text('telegram-state'), 'Alerts go to the chat -1001234567890.');
  assert.equal(await text('telegram-set'), 'Change');
  assert(await page.locator('#telegram-test').isVisible() && await page.locator('#telegram-off').isVisible());
  // Changing it shows the chat, never the token: an empty field keeps it.
  await page.locator('#telegram-set').click(); await page.locator('#telegram-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#telegram-chat').inputValue(), '-1001234567890'); assert.equal(await page.locator('#telegram-token').inputValue(), '');
  assert(!(await page.locator('#telegram-token').evaluate(input => input.required)), 'a saved token is asked for again');
  assert.match(await text('telegram-token-hint'), /^A token is saved\. Leave this empty to keep it/);
  await page.locator('#telegram-submit').click(); await page.locator('#telegram-dialog').waitFor({ state: 'hidden' }); await settled();
  await noticeIs('Saved: alerts go to Telegram. Send a test to check it.');

  stage = 'a test delivered';
  // While the test is on its way the button says so and waits; then the
  // notice says how it went, and the row lists it.
  await fixture('hold');
  await page.locator('#telegram-test').click();
  await page.locator('#telegram-test-label').filter({ hasText: 'Sending…' }).waitFor();
  assert.equal(await page.locator('#telegram-test').getAttribute('aria-disabled'), 'true');
  assert.equal(await page.locator('#mail-set').getAttribute('aria-disabled'), 'false', 'setting up mail waits for a test');
  assert.equal((await api('/api/alerts/test', { channel: 'telegram' })).status(), 429, 'a second test went while one was on its way');
  await fixture('release/sent');
  await noticeIs('The test message was delivered. Look in the chat.');
  await page.locator('#telegram-test-label').filter({ hasText: /^Test again in \d+ s$/ }).waitFor();
  const first = page.locator('.alert-send').first();
  assert.equal(await first.locator('.record-name').textContent(), 'Delivered Test'); assert.equal(await first.locator('.record-name .record-badge').textContent(), 'Test');
  assert.match(await first.locator('.record-meta').first().textContent(), /^Telegram · /);
  assert.equal(await first.getAttribute('data-outcome'), 'delivered');
  assert(!(await page.locator('#alert-sends-empty').isVisible()));
  await fixture('tick');
  await page.locator('#telegram-test-label').filter({ hasText: /^Send a test$/ }).waitFor();

  stage = 'a test refused';
  // Refused: in words, on the card, and as a mark on the menu that stays
  // across a reload.
  await fixture('answer/sign-in-refused');
  await page.locator('#telegram-test').click();
  await noticeIs('The test message was not delivered. Telegram refused the bot token.');
  await page.locator('#telegram-pill').filter({ hasText: 'Last send failed' }).waitFor();
  assert.equal(await page.locator('#telegram-pill').getAttribute('data-state'), 'warn');
  assert.equal(await text('telegram-state'), 'Alerts go to the chat -1001234567890. The last send failed. Telegram refused the bot token.');
  assert.equal(await page.locator('.alert-send').first().getAttribute('data-outcome'), 'failed');
  assert.equal(await page.locator('.alert-send').first().locator('.alert-why').textContent(), 'Telegram refused the bot token.');
  assert(await page.locator('#rail-alerts').isVisible(), 'no mark on the menu after a failed send');
  // Loaded afresh on another page, the mark comes from the session alone.
  await page.goto(config.Origin + '/activity'); await page.locator('#activity-panel').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#rail-alerts').isVisible(), 'the mark did not outlive a reload');
  assert.equal(await page.locator('#rail-alerts').getAttribute('aria-label'), 'An alert was not delivered');
  await page.locator('.rail-item[data-page=alerts]').click(); await page.waitForURL(config.Origin + '/alerts'); await page.locator('#alerts-panel').waitFor({ state: 'visible' }); await settled();
  await fixture('tick');

  stage = 'mail';
  // A mail server given as an address is refused in words; then one by
  // name is saved, with the recipients as typed.
  await page.locator('#mail-set').click(); await page.locator('#mail-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.evaluate(() => document.activeElement.id), 'mail-server');
  assert.equal(await page.locator('#mail-port').inputValue(), '587');
  await page.locator('#mail-server').fill('192.0.2.10'); await page.locator('#mail-port').selectOption('465'); await page.locator('#mail-username').fill('alerts');
  await page.locator('#mail-password').fill(config.MailPassword); await page.locator('#mail-from').fill('keybash@Example.com'); await page.locator('#mail-to').fill('ops@example.com;\nsecond@EXAMPLE.com');
  await page.locator('#mail-submit').click();
  await page.locator('#mail-dialog .dialog-notice').filter({ hasText: 'That was not taken. The mail server is a name, not an address' }).waitFor();
  assert.equal(await page.locator('#mail-password').inputValue(), '', 'a refused password stayed in the field');
  await page.locator('#mail-server').fill('SMTP.example.com'); await page.locator('#mail-password').fill(config.MailPassword); await page.locator('#mail-submit').click();
  await confirmed();
  await page.locator('#mail-dialog').waitFor({ state: 'hidden' }); await settled();
  await noticeIs('Saved: alerts go by e-mail. Send a test to check it.');
  assert.equal(await text('mail-state'), 'Alerts go to ops@example.com, second@example.com, from keybash@example.com, through smtp.example.com on port 465.');
  await page.locator('#mail-set').click(); await page.locator('#mail-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#mail-port').inputValue(), '465'); assert.equal(await page.locator('#mail-password').inputValue(), '');
  assert.equal(await page.locator('#mail-to').inputValue(), 'ops@example.com\nsecond@example.com');
  // The saved password is kept for its server, port and username alone:
  // another asks for one before anything is sent, and typing the same back
  // keeps it again.
  const kept = () => page.locator('#mail-password').evaluate(input => !input.required);
  const keptHint = /^A password is saved\. Leave this empty to keep it/, askedHint = 'The saved password stays with its server, port and username. Type the password for these.';
  assert(await kept()); assert.match(await text('mail-password-hint'), keptHint);
  for (const [change, back] of [[() => page.locator('#mail-server').fill('smtp.example.net'), () => page.locator('#mail-server').fill('SMTP.example.com')],
    [() => page.locator('#mail-port').selectOption('587'), () => page.locator('#mail-port').selectOption('465')],
    [() => page.locator('#mail-username').fill('other'), () => page.locator('#mail-username').fill('alerts')]]) {
    await change();
    assert(!(await kept()), 'another server, port or username keeps the saved password'); assert.equal(await text('mail-password-hint'), askedHint);
    await page.locator('#mail-submit').click();
    assert(await page.locator('#mail-dialog').isVisible() && await page.evaluate(() => document.activeElement.id) === 'mail-password', 'the sheet went without the password');
    await back();
    assert(await kept(), 'the same server asks for the password again'); assert.match(await text('mail-password-hint'), keptHint);
  }
  await page.locator('#mail-from').fill('other@example.com'); await page.locator('#mail-to').fill('third@example.com');
  assert(await kept(), 'another sender or recipient asks for the password');
  await page.locator('#mail-cancel').click(); await page.locator('#mail-dialog').waitFor({ state: 'hidden' });
  assert.equal((await (await api('/api/alerts', undefined, 'GET')).json()).mail.server, 'smtp.example.com', 'a sheet without its password was saved');
  // Changed by somebody else while the sheet is open, the gateway refuses it,
  // and the sheet says why and asks.
  const mail = { server: 'smtp.example.com', port: '465', username: 'alerts', password: config.MailPassword, from: 'keybash@example.com', to: 'ops@example.com second@example.com' };
  await page.locator('#mail-set').click(); await page.locator('#mail-dialog').waitFor({ state: 'visible' });
  assert.equal((await api('/api/alerts/mail', { ...mail, server: 'smtp.example.org' })).status(), 428, 'a second change went with the first one’s code');
  assert.equal((await api('/api/reauth/alerts', { code: await code() })).status(), 204);
  assert.equal((await api('/api/alerts/mail', { ...mail, server: 'smtp.example.org' })).status(), 204);
  await page.locator('#mail-submit').click();
  await page.locator('#mail-dialog .dialog-notice').filter({ hasText: 'The saved password is for another mail server, port or username, so it was not sent. Type the password for this one.' }).waitFor(); await settled();
  assert(!(await kept()), 'the sheet does not ask for the password it was refused for'); assert.equal(await text('mail-password-hint'), askedHint);
  await page.locator('#mail-password').fill(config.MailPassword); await page.locator('#mail-submit').click(); await confirmed();
  await page.locator('#mail-dialog').waitFor({ state: 'hidden' }); await settled();
  assert.equal(await text('mail-state'), 'Alerts go to ops@example.com, second@example.com, from keybash@example.com, through smtp.example.com on port 465.');
  // Each channel's words are its own, and each is marked on its own.
  await page.locator('#mail-test').click();
  await noticeIs('The test message was not delivered. The mail server refused the username or password.');
  await page.locator('#mail-pill').filter({ hasText: 'Last send failed' }).waitFor();
  await fixture('tick'); await fixture('answer/sent');
  await page.locator('#mail-test-label').filter({ hasText: /^Send a test$/ }).waitFor();
  await page.locator('#mail-test').click();
  await noticeIs('The test message was delivered. Look in the inbox.');
  await page.locator('#mail-pill').filter({ hasText: /^On$/ }).waitFor();
  assert.equal(await text('telegram-pill'), 'Last send failed', 'mail delivering hid Telegram failing');
  assert(await page.locator('#rail-alerts').isVisible(), 'mail delivering took the mark Telegram earned');
  assert.equal(await page.locator('.alert-send').count(), 4);
  await shot('alerts-set-up');

  stage = 'groups';
  // Turning a group off asks for the code first, seconds after another change;
  // without it the switch shows what is saved.
  await page.locator('label[for=group-health]').click();
  await page.locator('#stepup-dialog').waitFor({ state: 'visible' }); await shot('alerts-code'); await page.locator('#stepup-cancel').click();
  await noticeIs('Confirmation cancelled. Nothing changed.'); await settled();
  assert(await page.locator('#group-health').isChecked(), 'the switch shows a change that was not saved');
  await page.locator('label[for=group-health]').click(); await confirmed();
  await noticeIs('Health alerts are off: nothing of this group is sent.'); await settled();
  assert(!(await page.locator('#group-health').isChecked()) && await page.locator('#group-security').isChecked() && await page.locator('#group-requests').isChecked());
  assert.deepEqual((await (await api('/api/alerts', undefined, 'GET')).json()).groups, { security: true, requests: true, health: false });

  stage = 'turn off';
  // Turning a channel off asks first, forgets its secret, and takes its
  // mark with it.
  await page.locator('#telegram-off').click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await text('delete-title'), 'Turn off Telegram alerts?'); assert.equal(await text('delete-name'), 'The chat -1001234567890');
  assert.equal(await text('confirm-delete'), 'Turn off');
  assert.match(await text('delete-hint'), /^One last message says so there\. Then nothing more is sent, and Keybash forgets the bot token\./);
  await page.locator('#confirm-delete').click(); await confirmed(); await noticeIs('Telegram alerts are off, and the bot token is forgotten.'); await settled();
  assert.equal(await text('telegram-pill'), 'Off'); assert(!(await page.locator('#telegram-test').isVisible()));
  assert(!(await page.locator('#rail-alerts').isVisible()), 'the mark outlived its channel');
  // Set up again, it needs the token typed again.
  await page.locator('#telegram-set').click(); await page.locator('#telegram-dialog').waitFor({ state: 'visible' });
  assert(await page.locator('#telegram-token').evaluate(input => input.required), 'a forgotten token is not asked for');
  await page.locator('#telegram-cancel').click(); await page.locator('#telegram-dialog').waitFor({ state: 'hidden' });

  stage = 'a day of tests';
  // Twenty in a day, whoever sends them: the page says so and when the next
  // can go, and the button waits.
  for (let sent = 4; sent < 20; sent++) {
    await fixture('tick');
    assert.equal((await api('/api/alerts/test', { channel: 'mail' })).status(), 202, `test ${sent + 1} was refused`);
    while ((await (await api('/api/alerts', undefined, 'GET')).json()).testing) await new Promise(done => setTimeout(done, 20));
  }
  await fixture('tick');
  assert.equal(await text('mail-test-label'), 'Send a test');
  await page.locator('#mail-test').click();
  await noticeIs('Twenty test messages went out in the last 24 hours, the most Keybash sends. The next can go in 24 hours. Alerts still go out as usual.');
  await page.locator('#mail-test-label').filter({ hasText: /^Test again in 24 hours$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#mail-test').getAttribute('aria-disabled'), 'true');
  await shot('alerts-day');

  stage = 'just me';
  // Just me has nobody to ask for access: the Requests group is not shown.
  assert.equal((await api('/api/mode/change', { mode: 'personal' })).status(), 204);
  await page.reload(); await page.locator('#alerts-panel').waitFor({ state: 'visible' }); await settled();
  assert(!(await page.locator('#group-requests-row').isVisible()) && await page.locator('#group-security').isVisible(), 'Just me shows the Requests group');
  assert((await menu()).includes('alerts'), 'Just me has no Alerts');

  stage = 'a phone';
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload(); await page.locator('#alerts-panel').waitFor({ state: 'visible' }); await settled();
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the page scrolled sideways at 390px');
  await page.locator('#mail-set').click(); await page.locator('#mail-dialog').waitFor({ state: 'visible' });
  const [server, port] = await page.locator('.mail-server > div').evaluateAll(parts => parts.map(part => part.getBoundingClientRect().top));
  assert(port > server, 'the port does not go under the server on a phone');
  await shot('alerts-phone-mail');
  await page.locator('#mail-cancel').click();
  await page.setViewportSize({ width: 1280, height: 1000 });

  stage = 'what does not read';
  // Settings that do not read are said to be that, and not to be nothing.
  await page.route('**/api/alerts', async route => { const answer = await route.fetch(); await route.fulfill({ response: answer, json: { ...await answer.json(), unread: true, failed: true, telegram: null, mail: null, failing: [] } }); });
  await page.reload(); await page.locator('#alerts-unread').waitFor({ state: 'visible' }); await settled();
  for (const channel of ['telegram', 'mail']) {
    assert.equal(await text(`${channel}-pill`), 'Not read');
    assert.equal(await page.locator(`#${channel}-set`).getAttribute('aria-disabled'), 'true', `${channel} can be set up over what does not read`);
  }
  assert(await page.locator('#group-security').isDisabled() && await page.locator('#rail-alerts').isVisible());
  await shot('alerts-unread');
  await page.unroute('**/api/alerts');

  stage = 'the end';
  assert.deepEqual(errors, []); assert.deepEqual(external, []); assert.deepEqual(leaks, []);
  console.log('alerts page browser checks passed');
} catch (error) {
  console.error(`alerts page browser checks failed at ${stage}: ${error.message}`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
