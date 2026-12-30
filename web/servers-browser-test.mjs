import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { withKey } from './page-key-check.mjs';
import { readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { checkBackdrop, checkWayMoves } from './backdrop-check.mjs';
const config = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(new URL(config.Origin).hostname, '127.0.0.1');
const browser = await chromium.launch({ headless: true, args: ['--disable-3d-apis'], ...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1000 } });
// What the page copies is recorded here, never written to the workstation's clipboard.
await context.addInitScript(() => { globalThis.copiedText = []; Object.defineProperty(navigator, 'clipboard', { value: { writeText(text) { copiedText.push(text); return Promise.resolve(); } } }); });
const page = await context.newPage(); const errors = [], external = [];
page.on('pageerror', error => errors.push(error.name));
page.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) external.push('external request'); });
// What the API answers while accounts are handled, searched for secrets at
// the end. Only then: reading every answer slows the whole run.
const answers = [];
// A body the browser drops when its page moves on is never read; it waits at
// most ten seconds rather than holding the run.
const listen = response => { if (response.url().startsWith(config.Origin + '/api/')) answers.push(Promise.race([response.text(), new Promise(resolve => setTimeout(() => resolve(''), 10000).unref())]).catch(() => '')); };
function otp(seed, counter) {
  // Independent RFC 4226/6238 test oracle, never shipped by the application.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of seed) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const input = Buffer.alloc(8); input.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(input).digest();
  return ((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function settled() { await page.waitForFunction(() => !document.body.hasAttribute('data-busy')); }
const row = name => page.locator('.server-row').filter({ has: page.locator('.record-name', { hasText: new RegExp(`^${name}$`) }) });
const sheetNotice = id => page.locator(`#${id} .dialog-notice`);
const card = name => page.locator('.server-account', { has: page.locator('.server-account-name', { hasText: new RegExp(`^${name}$`) }) });
let stage = 'bootstrap';
try {
  await page.goto(config.Origin + '/login'); await page.locator('#setup-code').fill(config.Code); await page.locator('#setup-user').fill('alice'); await page.locator('#setup-password').fill(config.Password); await page.locator('#bootstrap button').click();
  await page.waitForURL(config.Origin + '/'); await settled();
  await page.locator('#begin-enroll').click(); await page.locator('#seed-panel').waitFor({ state: 'visible' }); const seed = await page.locator('#seed').textContent(); await settled();
  await page.locator('#enrollment-code').fill(otp(seed, Math.floor(Date.now() / 30000))); await page.locator('#enrollment button').click(); await page.locator('#recovery').waitFor({ state: 'visible' }); await settled();
  await page.locator('#saved-recovery').click(); await page.locator('#choose .choose-option', { hasText: 'A team' }).click(); await page.locator('#choose-done').click(); await page.locator('#vault').waitFor({ state: 'visible' }); await settled();

  stage = 'servers page';
  await page.locator('.rail-item[data-page=servers]').click(); await page.waitForURL(config.Origin + '/servers'); await page.locator('#servers-panel').waitFor({ state: 'visible' }); await settled();
  await row('Catalog box').waitFor();
  // The server from the file moved into the list with no account, so nobody
  // reaches it, and it is managed here like any other.
  assert.equal(await row('Catalog box').locator('.server-accounts').textContent(), 'No accounts yet: nobody can connect.', 'a server from the file came open to people');
  assert.equal(await row('Catalog box').getByRole('link', { name: 'Edit', exact: true }).count(), 1, 'a server from the file cannot be managed here');
  // Where a server may be is said only when an address falls outside it; the
  // page and the sheet say nothing of it while servers can be added.
  assert(await page.locator('#server-networks').isHidden(), 'the page spoke of networks while servers can be added');
  assert.equal(await page.locator('#server-inside').count(), 0, 'the networks are listed under the address again');
  // The guide holds what the page leaves unsaid, in a new tab, telling it nothing.
  assert.equal(await page.locator('#guide').getAttribute('href'), 'https://github.com/denyfirst/keybash/blob/main/docs/GUIDE.md#servers');
  assert.deepEqual([await page.locator('#guide').getAttribute('target'), await page.locator('#guide').getAttribute('rel')], ['_blank', 'noopener noreferrer']);
  assert(await page.locator('#add-server').isVisible(), 'no Add server button');
  assert.equal(await page.locator('.rail-item[href="/keys"], #new-connection, #add-record').count(), 0, 'the personal path is back');

  stage = 'refused addresses';
  await page.locator('#add-server').click(); await page.locator('#server-dialog').waitFor({ state: 'visible' });
  assert(await page.locator('#server-folder-field').isHidden(), 'a folder choice with no folders');
  await page.locator('#server-name').fill('Elsewhere'); await page.locator('#server-address').fill('10.21.0.7'); await page.locator('#server-submit').click();
  await sheetNotice('server-dialog').filter({ hasText: /outside the networks this Keybash may reach: 10\.20\.0\.0\/24\. To allow it/ }).waitFor(); await settled();
  assert(await page.locator('#server-check').isHidden(), 'a refused address moved on to comparing');
  await page.locator('#server-address').fill('10.20.0.9'); await page.locator('#server-submit').click();
  await sheetNotice('server-dialog').filter({ hasText: /No SSH server with an Ed25519 key answered/ }).waitFor(); await settled();

  stage = 'compare and add';
  // The picture on its cards sits beside the name: none for a terminal until
  // one is chosen, from the same pictures as on its page.
  assert.equal(await page.locator('#server-mark-name').textContent(), 'Picture on its cards: none. Choose');
  await page.locator('#server-mark').click(); assert.equal(await page.locator('#server-mark').getAttribute('aria-expanded'), 'true');
  assert.equal(await page.locator('#server-marks .system-option').count(), 20); assert.equal(await page.locator('#server-marks [aria-pressed=true]').count(), 0);
  await page.locator('#server-mark').click(); assert(await page.locator('#server-marks').isHidden(), 'the pictures stayed open');
  await page.locator('#server-name').fill('Build box'); await page.locator('#server-address').fill('10.20.0.7'); await page.locator('#server-submit').click();
  await page.locator('#server-check').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#server-print').textContent(), config.Fingerprint);
  assert.match(await page.locator('#server-check').textContent(), /ssh-keygen -lf \/etc\/ssh\/ssh_host_ed25519_key\.pub/);
  await page.locator('#server-submit').click(); await sheetNotice('server-dialog').filter({ hasText: /Compare the fingerprint/ }).waitFor(); await settled();
  assert.equal(await row('Build box').count(), 0, 'a server was added before its fingerprint was compared');
  // Changing the address after reading starts the comparison over.
  await page.locator('#server-port').fill('2222'); assert(await page.locator('#server-check').isHidden(), 'a changed address kept the old fingerprint');
  await page.locator('#server-port').fill('22'); await page.locator('#server-submit').click(); await page.locator('#server-check').waitFor({ state: 'visible' }); await settled();
  await page.locator('#server-same').check(); await page.locator('#server-submit').click();

  stage = 'first account';
  // Adding a server leads straight to its own page and its first account.
  await page.locator('#account-dialog').waitFor({ state: 'visible' }); await settled();
  await page.waitForURL(/\/servers\/[a-f0-9]{32}$/); const buildID = page.url().slice(-32);
  assert.equal(await page.locator('h1').textContent(), 'Build box'); assert.equal(await page.locator('#back-link').textContent(), 'Servers');
  assert.equal(await page.locator('#account-title').textContent(), 'Add an account on Build box');
  assert.match(await page.locator('#account-lead').textContent(), /^Build box was added\. Now the account people sign in as: until it has one, nobody can connect\.$/);
  assert.equal(await sheetNotice('account-dialog').textContent(), '', 'the sheet says twice that the server was added');
  assert.match(await page.locator('#account-user-hint').textContent(), /^The name you type to sign in on Build box, for example root or deploy\. It must already exist there\.$/);
  // alice is the only person who may be put on it, so she is ticked already.
  assert.deepEqual(await page.locator('#account-people .role-option strong').allTextContents(), ['alice (you)']); assert(await page.locator('#account-people input').isChecked());
  assert.deepEqual(await (await page.request.get(config.Origin + '/api/access', { headers: await withKey(page) })).json(), [], 'the administrator reaches a server before an account lists her');
  // Each kind says what it is, the chosen one looks chosen, and the button says what it does.
  const look = kind => page.locator(`#account-kind [data-kind=${kind}]`).evaluate(element => getComputedStyle(element).backgroundColor);
  assert.equal(await page.locator('#account-submit').textContent(), 'Make the key'); assert(await page.locator('#account-secret-field').isHidden(), 'a key made here asked for a password');
  assert.match(await page.locator('#account-kind-hint').textContent(), /Nobody ever sees the key/);
  assert.notEqual(await look('ssh-key'), await look('password'), 'the chosen kind looked like the other');
  // Why Keybash does not take your own key is a closed fold under the key.
  assert(await page.locator('#account-own-key').isVisible() && !await page.locator('#account-own-key').evaluate(fold => fold.open), 'the reason for a key made here was missing or open');
  await page.locator('#account-own-key summary').click();
  assert.match(await page.locator('#account-own-key').textContent(), /Anyone holding one could sign in without Keybash/);
  await page.locator('#account-kind [data-kind=password]').click();
  assert(await page.locator('#account-own-key').isHidden(), 'a password showed why not your own key');
  assert.equal(await page.locator('#account-submit').textContent(), 'Save the password'); assert(await page.locator('#account-secret-field').isVisible());
  assert.match(await page.locator('#account-kind-hint').textContent(), /^Typed once here and never shown again\. Anyone who already knows it can still sign in without Keybash/);
  assert.notEqual(await look('ssh-key'), await look('password'), 'the chosen kind looked like the other');
  await page.locator('#account-kind [data-kind=ssh-key]').click();
  page.on('response', listen);
  await page.locator('#account-user').fill('deploy'); await page.locator('#account-submit').click();
  await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  // The command first checks that it runs as the account, and writes nothing
  // otherwise.
  const keyLine = /^\[ "\$\(id -un\)" = 'deploy' \] \|\| \{ echo 'Sign in as deploy, then run this again\.' >&2; false; \} && mkdir -p ~\/\.ssh && chmod 700 ~\/\.ssh && printf '\\n%s\\n' 'restrict,pty ssh-ed25519 [A-Za-z0-9+/]+={0,2} keybash' >> ~\/\.ssh\/authorized_keys && chmod 600 ~\/\.ssh\/authorized_keys$/;
  // The same line for Windows OpenSSH, spelled out: an administrator's goes in
  // the one file Windows keeps for Administrators and SYSTEM alone, anyone
  // else's in their profile, each after a break of its own.
  const windowsKey = (command, who = 'deploy') => [
    `$line = '${command.match(/'(restrict,pty [^']+)'/)[1]}'`,
    ...who ? [`if ($env:USERNAME -ne '${who}') { throw 'Sign in as ${who}, then run this again.' }`] : [],
    '$groups = whoami /groups',
    "if ($groups -match 'S-1-5-32-544\\b') {",
    "  if (-not ($groups -match 'S-1-16-12288\\b')) { throw 'Open PowerShell with Run as administrator, then run this again.' }",
    '  $file = "$env:ProgramData\\ssh\\administrators_authorized_keys"',
    "  Add-Content -Path $file -Value '', $line -Encoding ascii -ErrorAction Stop",
    "  icacls.exe $file /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F'",
    "  icacls.exe $file /setowner '*S-1-5-32-544'",
    '} else {',
    '  New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\\.ssh" | Out-Null',
    "  Add-Content -Path \"$env:USERPROFILE\\.ssh\\authorized_keys\" -Value '', $line -Encoding ascii -ErrorAction Stop",
    '}',
  ].join('\n');
  // Putting the key on the server is one task, in steps, with one way out.
  assert.equal(await page.locator('#key-title').textContent(), 'Now put the key on Build box');
  assert.equal(await page.locator('#key-lead').textContent(), 'Until its line is there, nobody can sign in as deploy.');
  assert.equal(await page.locator('#key-step-open').textContent(), 'On Build box, open a terminal signed in as deploy.');
  assert.equal(await page.locator('#key-step-end').textContent(), 'Connect once from Your servers. This account then shows Set up.');
  assert.deepEqual(await page.locator('#key-dialog .dialog-actions button:visible').allTextContents(), ['Done']);
  assert.deepEqual(await page.locator('#key-system .segment').allTextContents(), ['Linux, macOS, BSD', 'Windows']);
  assert.equal(await page.locator('#key-system [aria-pressed=true]').textContent(), 'Linux, macOS, BSD', 'a server not marked Windows started with PowerShell');
  assert.equal(await page.locator('#key-command-head').textContent(), 'Shell on Build box, as deploy');
  const firstKey = await page.locator('#key-command').textContent(); assert.match(firstKey, keyLine);
  // The command's own Copy copies it whole.
  await page.locator('#key-dialog .command-box').first().locator('.copy-chip').click(); await page.waitForFunction(() => copiedText.length === 1); await settled();
  assert.equal(await page.evaluate(() => copiedText[0]), firstKey, 'Copy took other text than the command');
  await page.evaluate(() => { copiedText.length = 0; });
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  assert.equal(await card('deploy').locator('.server-account-how').textContent(), 'Key kept by Keybash');
  assert.equal(await card('deploy').locator('.account-state').textContent(), 'Not set up yet');
  // The card changes nothing but its own step here: the account is edited on
  // its own page, wherever it is.
  assert.deepEqual(await card('deploy').locator('.server-account-actions button').allTextContents(), ['Put the key on the server', 'Remove']);
  assert.equal(await card('deploy').locator('.server-account-actions a').textContent(), 'Edit');
  assert.match(await card('deploy').locator('.server-account-actions a').getAttribute('href'), /^\/accounts\/[a-f0-9]{32}$/);
  assert.deepEqual(await card('deploy').locator('.chip-name').allTextContents(), ['alice (you)']);
  assert.equal(await card('deploy').locator('button.person-chip').count(), 0, 'a chip on the server page opened a sheet');
  // Another account on the server needs another name, whatever its case.
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  await page.locator('#account-user').fill('Deploy'); await page.locator('#account-submit').click();
  await sheetNotice('account-dialog').filter({ hasText: /already has an account with that name/ }).waitFor(); await settled();
  await page.locator('#account-cancel').click(); await page.locator('#account-dialog').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('.server-account').count(), 1);

  stage = 'key not set up';
  // Until the key has worked once, its card shows the same line again, and
  // offers no new key.
  await card('deploy').getByRole('button', { name: 'Put the key on the server', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-title').textContent(), 'Put the key on Build box');
  assert.equal(await page.locator('#key-command').textContent(), firstKey);
  // The same key for a Windows server: PowerShell, one click away, copied whole.
  await page.locator('#key-system [data-system=windows]').click();
  assert.equal(await page.locator('#key-system [aria-pressed=true]').textContent(), 'Windows');
  assert.equal(await page.locator('#key-step-open').textContent(), 'On Build box, open PowerShell signed in as deploy. If deploy is an administrator there, open it with Run as administrator.');
  assert.equal(await page.locator('#key-command-head').textContent(), 'PowerShell on Build box, as deploy');
  const windowsCommand = await page.locator('#key-command').textContent(); assert.equal(windowsCommand, windowsKey(firstKey));
  // Its lines keep their shape and scroll inside their box, even on a phone.
  assert.equal(await page.locator('#key-command').evaluate(command => getComputedStyle(command).whiteSpace), 'pre', 'the PowerShell lines wrapped');
  await page.setViewportSize({ width: 390, height: 900 });
  assert(await page.locator('#key-dialog').evaluate(sheet => sheet.scrollWidth <= sheet.clientWidth), 'the key sheet scrolled sideways at 390px');
  await page.setViewportSize({ width: 1280, height: 1000 });
  await page.locator('#key-dialog .command-box').first().locator('.copy-chip').click(); await page.waitForFunction(() => copiedText.length === 1); await settled();
  assert.equal(await page.evaluate(() => copiedText[0]), windowsCommand, 'Copy took other text than the PowerShell command');
  await page.evaluate(() => { copiedText.length = 0; });
  await page.locator('#key-system [data-system=posix]').click();
  assert.equal(await page.locator('#key-command').textContent(), firstKey);
  await page.locator('#key-system [data-system=windows]').click();
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await card('deploy').getByRole('button', { name: 'Put the key on the server', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-command').textContent(), firstKey, 'a choice outlived its sheet');
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  // A name that is not plain is never written into a command: the check of
  // who runs it is left out rather than quoted. The same key, under such a
  // name, as the list would bring it.
  const oddName = "o'brien; touch x";
  await page.route(config.Origin + '/api/servers', async route => {
    const response = await route.fetch(), body = await response.json();
    for (const account of body.accounts) if (account.username === 'deploy') account.username = oddName;
    await route.fulfill({ response, body: JSON.stringify(body), contentType: 'application/json; charset=utf-8' });
  });
  await page.reload(); await card('o.brien; touch x').waitFor(); await settled();
  await card('o.brien; touch x').getByRole('button', { name: 'Put the key on the server', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-command').textContent(), firstKey.replace(/^.*?&& (?=mkdir)/, ''), 'a name that is not plain reached the shell command');
  await page.locator('#key-system [data-system=windows]').click();
  assert.equal(await page.locator('#key-command').textContent(), windowsKey(firstKey, ''), 'a name that is not plain reached the PowerShell command');
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await page.unroute(config.Origin + '/api/servers'); await page.reload(); await card('deploy').waitFor(); await settled();

  stage = 'this server';
  // The identity card offers its check and Edit; Edit, the picture, its
  // folder (ADR 0017) and removing the server sit under This server too.
  assert.deepEqual(await page.locator('#server-card button').allTextContents(), ['Check identity', 'Edit'], 'the identity card offered more than its check and Edit');
  assert.equal(await page.locator('#server-card .record-name').textContent(), 'Server identity');
  assert.equal(await page.locator('#server-name-now').textContent(), 'Build box · 10.20.0.7:22');
  assert.equal(await page.locator('#server-system-now').textContent(), 'Not chosen');
  assert.equal(await page.locator('#guide').getAttribute('href'), 'https://github.com/denyfirst/keybash/blob/main/docs/GUIDE.md#a-servers-page');
  assert.deepEqual(await page.locator('#server-settings button').allTextContents(), ['Edit', 'Choose', 'Choose', 'Change', 'Remove server']);
  assert.equal(await page.locator('#server-folder-now').textContent(), 'None');
  // File transfer starts off on every server (ADR 0011).
  assert.equal(await page.locator('#server-files-now').textContent(), 'Off');
  await page.locator('#server-system').click(); await page.locator('#system-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#system-title').textContent(), 'What runs on Build box?');
  await page.locator('#system-cancel').click(); await page.locator('#system-dialog').waitFor({ state: 'hidden' });

  stage = 'edit the server';
  // Edit holds its name and where it is (ADR 0005). It opens on both, and
  // says nothing of moving until the address or port changes.
  const editSays = () => Promise.all([page.locator('#edit-moves').isVisible(), page.locator('#edit-check').isVisible(), page.locator('#edit-paste').isVisible(), page.locator('#edit-submit').textContent()]);
  await page.locator('#server-edit').click(); await page.locator('#edit-dialog').waitFor({ state: 'visible' });
  assert.deepEqual(await Promise.all(['#edit-name', '#edit-address', '#edit-port'].map(id => page.locator(id).inputValue())), ['Build box', '10.20.0.7', '22']);
  assert.equal(await page.locator('#edit-port-label').textContent(), 'SSH port');
  assert(await page.locator('#edit-fixed').isHidden(), 'a server at an address was said to be fixed');
  assert.deepEqual(await editSays(), [false, false, false, 'Save']);
  // Nothing changed: Save only closes it, and nothing is sent.
  const edits = []; const watchEdits = request => { if (request.method() === 'POST' && /\/api\/servers\//.test(request.url())) edits.push(new URL(request.url()).pathname); };
  page.on('request', watchEdits);
  await page.locator('#edit-submit').click(); await page.locator('#edit-dialog').waitFor({ state: 'hidden' }); await settled();
  assert.deepEqual(edits, [], 'an unchanged sheet sent a change');
  // A different key answers at the new address: it is read and shown beside
  // the one pinned now, and Save waits for the console comparison.
  await page.locator('#server-card').getByRole('button', { name: 'Edit', exact: true }).click(); await page.locator('#edit-dialog').waitFor({ state: 'visible' });
  await page.locator('#edit-address').fill('10.20.0.27');
  assert.deepEqual(await editSays(), [true, false, false, 'Save']);
  await page.locator('#edit-submit').click(); await page.locator('#edit-check').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual(await editSays(), [false, true, false, 'Save with the new key']);
  assert.deepEqual([await page.locator('#edit-pinned').textContent(), await page.locator('#edit-print').textContent()], [config.Fingerprint, config.Moved]);
  assert(!await page.locator('#edit-same').isChecked(), 'the comparison came ticked');
  await page.locator('#edit-submit').click(); await sheetNotice('edit-dialog').filter({ hasText: /^Compare the fingerprint on the server’s console first, then tick the box\.$/ }).waitFor();
  assert.deepEqual(edits, ['/api/servers/' + buildID + '/address-scan'], 'the server moved before its new key was compared');
  // Going elsewhere starts over: where its own key answers, it moves at once
  // with that key, and the page says so.
  await page.locator('#edit-address').fill('10.20.0.17');
  assert.deepEqual(await editSays(), [true, false, false, 'Save']);
  assert.equal(await sheetNotice('edit-dialog').textContent(), '', 'the old answer stayed for another address');
  await page.locator('#edit-submit').click(); await page.locator('#edit-dialog').waitFor({ state: 'hidden' }); await settled();
  page.off('request', watchEdits);
  assert.deepEqual(edits.slice(1), ['/api/servers/' + buildID + '/address-scan', '/api/servers/' + buildID + '/address']);
  assert.equal(await page.locator('#notice').textContent(), 'Build box moved to 10.20.0.17:22. Open sessions to it were closed.');
  assert.equal(await page.locator('#server-name-now').textContent(), 'Build box · 10.20.0.17:22');
  assert.match(await page.locator('#server-card .record-meta').textContent(), /^Terminal \(SSH\) · 10\.20\.0\.17:22/);
  assert.equal(await page.locator('#server-card .fingerprint').textContent(), config.Fingerprint, 'the pinned key changed on a move to its own key');
  // Its account and the person on it came along.
  assert.equal(await card('deploy').count(), 1, 'the account did not move with the server');
  assert.equal((await page.request.post(`${config.Origin}/__fixture/next-minute`, { headers: { 'X-Fixture-Control': config.Control } })).status(), 204);

  stage = 'narrow pages';
  // At any width the list keeps a server's fingerprint readable on its own
  // page, each action keeps its words on one line, and nothing scrolls sideways.
  for (const width of [390, 820, 1100, 1280]) {
    await page.setViewportSize({ width, height: 1000 });
    assert.deepEqual(await page.locator('#server-card button, .server-account button, #server-settings button').evaluateAll(buttons => buttons.filter(b => b.getBoundingClientRect().height > 44).map(b => b.textContent)), [], `an action wrapped its words at ${width}px`);
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `the server's page scrolled sideways at ${width}px`);
    if (width > 390) assert((await page.locator('#server-card .fingerprint').boundingBox()).width >= 180, `the fingerprint was squeezed at ${width}px`);
  }
  await page.setViewportSize({ width: 1280, height: 1000 });
  await page.locator('#back-link').click(); await page.waitForURL(config.Origin + '/servers'); await row('Build box').waitFor(); await settled();
  assert.equal(await row('Build box').locator('.server-accounts').textContent(), 'Account: deploy · 1 person signs in');
  for (const width of [820, 1280]) {
    await page.setViewportSize({ width, height: 1000 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `the list scrolled sideways at ${width}px`);
  }
  await page.setViewportSize({ width: 1280, height: 1000 });

  stage = 'your servers';
  // alice finds it ready on her own page, and sees nothing of it but the
  // account's name.
  await page.locator('.rail-item[data-page=access]').click(); await page.waitForURL(config.Origin + '/'); await settled();
  const accessCard = page.locator('#access .server-card'); await accessCard.waitFor();
  assert.equal(await accessCard.count(), 1);
  assert.equal(await accessCard.locator('.server-name').textContent(), 'Build box');
  assert.equal(await accessCard.locator('.server-kind').textContent(), 'Terminal (SSH)');
  assert.equal(await accessCard.locator('.trust-state').textContent(), 'Ready');
  assert.match(await accessCard.locator('.server-screen').textContent(), /^deploy@Build box ~ \$ /);
  assert.equal(await accessCard.getByRole('button').count(), 0, 'a card offered to change its account');
  const deployID = await accessCard.getAttribute('data-account'); assert.match(deployID, /^[a-f0-9]{32}$/);
  assert.equal(await page.locator('#access-foot').textContent(), '', 'an administrator was told what the guide says');
  // File transfer is off on Build box, so it offers no Files and is not on the
  // Files page, which stays in the menu and says how it is turned on.
  assert.equal(await accessCard.locator('a.files-link').count(), 0, 'a server with file transfer off offered Files');
  await page.locator('.rail-item[data-page=files]').click(); await page.waitForURL(config.Origin + '/files'); await page.locator('#files-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('.drive-card').count(), 0, 'a server with file transfer off is on the Files page');
  assert.equal(await page.locator('#drives .empty-title').textContent(), 'No servers for files yet');
  assert.equal(await page.locator('#drives .empty-state a').getAttribute('href'), '/servers');
  await page.locator('.rail-item[data-page=access]').click(); await page.waitForURL(config.Origin + '/'); await accessCard.waitFor(); await settled();
  // The line sits in the card's own scheme, not on a dark patch.
  assert(await accessCard.locator('.server-screen').evaluate(line => {
    const probe = document.createElement('div'); probe.style.background = 'var(--paper-sunk)'; document.body.append(probe);
    const sunk = getComputedStyle(probe).backgroundColor; probe.remove(); return getComputedStyle(line).backgroundColor === sunk;
  }), 'the card line is not on the page’s sunken surface');
  const connect = accessCard.getByRole('link', { name: 'Connect', exact: true });
  assert.equal(await connect.getAttribute('href'), `/remote/ssh/${deployID}`);

  stage = 'card states';
  // A card offers to connect only when ready. The page takes no field it does
  // not show, so a row with another one is refused whole, as are two rows for
  // one account.
  const listed = { account: deployID, server: buildID, name: 'Build box', protocol: 'ssh', username: 'deploy', trust: 'verified' };
  const answerAccess = rows => page.route(config.Origin + '/api/access', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(rows) }));
  for (const [trust, words, help] of [['stopped', 'Server changed', /shows a different certificate/], ['unavailable', 'Unavailable', /does not open right now/]]) {
    await answerAccess([{ ...listed, trust }]); await page.reload(); await accessCard.waitFor(); await settled();
    assert.equal(await accessCard.locator('.trust-state').textContent(), words);
    assert.match(await accessCard.locator('.server-help').textContent(), help);
    assert.equal(await accessCard.getByRole('link').count(), 0, `a ${trust} card offered to connect`);
    await page.unroute(config.Origin + '/api/access');
  }
  for (const rows of [[{ ...listed, secret: 'synthetic' }], [listed, listed], [{ ...listed, protocol: 'vnc' }]]) {
    await answerAccess(rows); await page.reload(); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await accessCard.count(), 0, 'the page showed rows it should refuse');
    await page.unroute(config.Origin + '/api/access');
  }
  await page.reload(); await accessCard.waitFor(); await settled();

  stage = 'blocked and until';
  // ADR 0016. A blocked card says so and why, offers nothing, and its line
  // ends in a lock; an end shows as a chip, amber within the last hour. A
  // term of any other shape is refused whole.
  const at = Math.floor(Date.now() / 1000);
  await answerAccess([{ ...listed, blocked: true }]); await page.reload(); await accessCard.waitFor(); await settled();
  assert.equal(await accessCard.getAttribute('data-access'), 'blocked');
  assert.equal(await accessCard.locator('.trust-state').textContent(), 'Blocked');
  assert.match(await accessCard.locator('.server-help').textContent(), /^An administrator blocked your access to this server\./);
  assert.equal(await accessCard.getByRole('link').count(), 0, 'a blocked card offered to connect');
  assert.equal(await accessCard.locator('.screen-lock').count(), 1, 'the blocked line has no lock');
  assert.equal(await accessCard.locator('.cursor').count(), 0, 'the blocked line still waits with a cursor');
  await page.unroute(config.Origin + '/api/access');
  // An end in another year says which: the far one always, the near one in
  // the last days of December.
  for (const days of [400, 3]) {
    await answerAccess([{ ...listed, until: at + days * 86400 }]); await page.reload(); await accessCard.waitFor(); await settled();
    const year = new Date((at + days * 86400) * 1000).getFullYear();
    assert.match(await accessCard.locator('.term-chip').textContent(), new RegExp(`^Until [A-Z][a-z]{2} \\d{1,2} [A-Z][a-z]{2}${year === new Date().getFullYear() ? '' : ` ${year}`}, \\d{2}:\\d{2}$`));
  }
  assert.equal(await accessCard.locator('.term-chip').getAttribute('data-term'), 'until');
  assert.equal(await accessCard.getByRole('link', { name: 'Connect', exact: true }).count(), 1, 'a card with an end does not connect');
  await page.unroute(config.Origin + '/api/access');
  await answerAccess([{ ...listed, until: at + 20 * 60 }]); await page.reload(); await accessCard.waitFor(); await settled();
  assert.match(await accessCard.locator('.term-chip').textContent(), /^Ends in (19|20|21) min$/);
  assert.equal(await accessCard.locator('.term-chip').getAttribute('data-term'), 'soon');
  await page.unroute(config.Origin + '/api/access');
  for (const rows of [[{ ...listed, blocked: false }], [{ ...listed, until: -5 }], [{ ...listed, until: String(at + 600) }], [{ ...listed, until: at + 0.5 }]]) {
    await answerAccess(rows); await page.reload(); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await accessCard.count(), 0, `the page showed a term it should refuse: ${JSON.stringify(rows[0])}`);
    await page.unroute(config.Origin + '/api/access');
  }
  // The page follows access with no reload: it asks again just after an end
  // set for a card, which then goes, and when its tab comes back. The end counts
  // from here: on a busy machine the steps above take longer than it lasts.
  await answerAccess([{ ...listed, until: Math.floor(Date.now() / 1000) + 5 }]); await page.reload(); await accessCard.waitFor(); await settled();
  await page.unroute(config.Origin + '/api/access'); await answerAccess([]);
  await accessCard.waitFor({ state: 'detached', timeout: 15000 });
  await page.unroute(config.Origin + '/api/access'); await answerAccess([{ ...listed, blocked: true }]);
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await page.locator('#access .server-card[data-access=blocked]').waitFor({ timeout: 5000 });
  await page.unroute(config.Origin + '/api/access');
  // The server list's terms are checked whole as well: one for someone not on
  // the account, or one with nothing set, is refused, and no account shows.
  const list = await (await page.request.get(config.Origin + '/api/servers', { headers: await withKey(page) })).json();
  // Each account comes once, with the IDs of those on a server in its row.
  const firstOn = view => view.accounts.find(a => a.id === view.servers.find(s => s.id === buildID).accounts[0]);
  for (const bad of [{ person: 'f'.repeat(32), blocked: true }, { person: firstOn(list).people[0] }]) {
    const changed = structuredClone(list); firstOn(changed).terms = [bad];
    await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(changed) }));
    await page.goto(`${config.Origin}/servers/${buildID}`); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await page.locator('.server-account').count(), 0, `the page showed a term it should refuse: ${JSON.stringify(bad)}`);
    await page.unroute(config.Origin + '/api/servers');
  }
  await page.goto(config.Origin + '/'); await accessCard.waitFor(); await settled();

  stage = 'folders on the page';
  // ADR 0017. Your servers groups the cards by folder name, the others last,
  // and past six servers offers Find, which filters as you type and says when
  // nothing matches. A folder closed stays closed after a reload, in this
  // browser only. A folder of another shape is refused whole.
  const foldered = Array.from({ length: 8 }, (_, i) => ({ ...listed, account: 'a'.repeat(31) + i, server: 'c'.repeat(31) + i, name: `Box ${i}`, ...(i < 3 ? { folder: 'Production' } : i < 5 ? { folder: 'Finance' } : {}) }));
  // A second account on Box 0: four cards in Production, still three servers.
  foldered.push({ ...listed, account: 'a'.repeat(31) + '8', server: 'c'.repeat(31) + '0', name: 'Box 0', username: 'admin', folder: 'Production' });
  await answerAccess(foldered); await page.reload(); await settled(); await page.locator('#access .folder').first().waitFor();
  assert.deepEqual(await page.locator('#access .folder-name').allTextContents(), ['Finance', 'Production', 'Other servers']);
  assert.deepEqual(await page.locator('#access .folder-count').allTextContents(), ['2 servers', '3 servers', '3 servers']);
  assert(await page.locator('#access-find-row').isVisible(), 'eight servers and no Find');
  await page.locator('#access-find').fill('box 6');
  assert.equal(await page.locator('#access .server-card:not([hidden])').count(), 1);
  assert(await page.locator('#access .folder[data-folder="a:Production"]').isHidden(), 'a folder with no match still shows');
  await page.locator('#access-find').fill('PRODUCTION');
  assert.equal(await page.locator('#access .server-card:not([hidden])').count(), 4, 'Find does not match a folder name');
  await page.locator('#access-find').fill('nothing like it');
  assert(await page.locator('#access-find-none').isVisible(), 'Find says nothing when nothing matches');
  await page.locator('#access-find').fill(''); assert(await page.locator('#access-find-none').isHidden());
  const financeToggle = () => page.locator('#access .folder-toggle', { hasText: 'Finance' });
  await financeToggle().click(); assert.equal(await financeToggle().getAttribute('aria-expanded'), 'false');
  await page.reload(); await settled(); await page.locator('#access .folder').first().waitFor();
  assert.equal(await financeToggle().getAttribute('aria-expanded'), 'false', 'a closed folder opened again after a reload');
  assert(await page.locator('#access .folder[data-folder="a:Finance"] .folder-body').isHidden());
  // Finding opens a closed folder that holds a match, and its button says so;
  // an empty field closes it again.
  await page.locator('#access-find').fill('box 3');
  assert.equal(await financeToggle().getAttribute('aria-expanded'), 'true', 'a folder opened by Find says it is closed');
  await page.locator('#access-find').fill('');
  assert.equal(await financeToggle().getAttribute('aria-expanded'), 'false');
  await financeToggle().click(); assert(await page.locator('#access .folder[data-folder="a:Finance"] .folder-body').isVisible());
  for (const width of [1440, 1840]) { await page.setViewportSize({ width, height: 1000 }); await checkBackdrop(page, 'room', `Your servers in folders at ${width} px`); }
  // A long name clears as much more of the drawing.
  await page.unroute(config.Origin + '/api/access'); await answerAccess(foldered.map(row => row.folder ? { ...row, folder: `${row.folder}, for the main office and all of its branches abroad` } : row));
  await page.setViewportSize({ width: 1000, height: 1000 }); await page.reload(); await settled(); await page.locator('#access .folder').first().waitFor(); await checkBackdrop(page, 'room', 'a folder with a long name');
  await page.setViewportSize({ width: 1280, height: 1000 });
  await page.unroute(config.Origin + '/api/access');
  for (const rows of [[{ ...listed, folder: '' }], [{ ...listed, folder: ' Padded' }], [{ ...listed, folder: 5 }]]) {
    await answerAccess(rows); await page.reload(); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await accessCard.count(), 0, `the page showed a folder it should refuse: ${JSON.stringify(rows[0].folder)}`);
    await page.unroute(config.Origin + '/api/access');
  }
  // The Servers page groups the same way; a list whose folders do not fit is
  // refused, and so is a server in a folder the list does not hold.
  const withFolders = structuredClone(list); const productionID = 'b'.repeat(32);
  withFolders.folders = [{ id: productionID, name: 'Production' }]; withFolders.servers.find(s => s.id === buildID).folder = productionID;
  await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(withFolders) }));
  await page.goto(config.Origin + '/servers'); await settled(); await page.locator('#servers .folder').first().waitFor();
  assert.equal(await page.locator('#servers .folder-name').first().textContent(), 'Production');
  // The room of servers behind the page keeps clear of its words and buttons,
  // from the narrowest page with a menu to a very wide screen.
  for (const width of [800, 1440, 2560]) { await page.setViewportSize({ width, height: 1000 }); await checkBackdrop(page, 'room', `Servers at ${width} px`); }
  // Each page of the menu has its own way through the room.
  await page.setViewportSize({ width: 1440, height: 1000 }); await checkWayMoves(page, 'activity', 'servers'); await settled();
  for (const name of await page.locator('.rail-item:not([hidden])').evaluateAll(items => items.map(item => item.dataset.page))) {
    await page.locator(`.rail-item[data-page=${name}]`).click(); await page.locator(`.rail-item[data-page=${name}][aria-current=page]`).waitFor(); await settled();
    for (const width of [1440, 800]) { await page.setViewportSize({ width, height: 1000 }); await checkBackdrop(page, 'room', `the page ${name} at ${width} px`); }
  }
  await page.locator('.rail-item[data-page=servers]').click(); await settled(); await page.locator('#servers .folder').first().waitFor(); await page.setViewportSize({ width: 1280, height: 1000 });
  assert.equal(await page.locator(`#servers .folder[data-folder="s:${productionID}"] .server-row[data-server="${buildID}"]`).count(), 1, 'the server is not in its folder');
  // A server added from a folder goes straight in. A folder's head and its
  // empty note open Add a server with it chosen, the page's button with none;
  // the folder goes with the add; a folder deleted meanwhile is said in words,
  // with the choices fetched again and what was typed kept; and the folder
  // added to shows open afterwards.
  await page.unroute(config.Origin + '/api/servers');
  const stagingID = 'e'.repeat(32), gateID = 'f'.repeat(32), adding = structuredClone(withFolders), sent = [], replies = [];
  adding.folders.push({ id: stagingID, name: 'Staging' });
  const print = 'SHA256:' + 'A'.repeat(43);
  await page.route(config.Origin + '/api/servers', route => {
    if (route.request().method() !== 'POST') return route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(adding) });
    sent.push(route.request().postDataJSON()); return route.fulfill(replies.shift());
  });
  await page.route(config.Origin + '/api/servers/scan', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ fingerprint: print, algorithm: 'ssh-ed25519' }) }));
  await page.goto(config.Origin + '/servers'); await settled(); await page.locator('#servers .folder').first().waitFor();
  const chosenFolder = () => page.locator('#server-folder-pick option:checked').textContent();
  const quiet = () => page.locator('#server-folder-box').getAttribute('data-none');
  // A folder's own actions are Rename and Delete, each naming it; a server
  // goes in from Add server above, or from Add one here in an empty folder.
  const folderOwn = page.locator(`#servers .folder[data-folder="s:${productionID}"] .folder-actions button`);
  assert.deepEqual(await folderOwn.allTextContents(), ['Rename', 'Delete']);
  assert.deepEqual(await folderOwn.evaluateAll(all => all.map(button => button.getAttribute('aria-label'))), ['Rename Production', 'Delete Production']);
  assert.equal(await page.locator('#servers button.folder-add').count(), 0, 'a folder offers its own Add server');
  // They stand together on their own ground, as Cards and List do, and end
  // where that switch ends.
  const folderBox = page.locator(`#servers .folder[data-folder="s:${productionID}"] .folder-actions`), right = box => box.evaluate(el => Math.round(el.getBoundingClientRect().right));
  assert.notEqual(await folderBox.evaluate(el => getComputedStyle(el).backgroundColor), 'rgba(0, 0, 0, 0)', 'the folder actions have no ground of their own');
  assert.equal(await right(folderBox), await right(page.locator('#server-view')), 'the folder actions do not line up with Cards and List');
  await page.locator(`#servers .folder[data-folder="s:${stagingID}"] .folder-empty`).getByRole('button', { name: 'Add one here, in Staging', exact: true }).click();
  await page.locator('#server-dialog').waitFor({ state: 'visible' });
  assert.equal(await chosenFolder(), 'Staging'); assert.equal(await quiet(), null, 'a chosen folder looks like none');
  assert.deepEqual(await page.locator('#server-folder-pick option').allTextContents(), ['No folder', 'Production', 'Staging']);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'server-name', 'the sheet did not start at the name');
  await page.locator('#server-cancel').click();
  const productionToggle = page.locator(`#servers .folder[data-folder="s:${productionID}"] .folder-toggle`);
  await productionToggle.click(); assert.equal(await productionToggle.getAttribute('aria-expanded'), 'false');
  await page.locator('#add-server').click(); await page.locator('#server-dialog').waitFor({ state: 'visible' });
  assert.equal(await chosenFolder(), 'No folder'); assert.equal(await quiet(), '', 'no folder does not look like none');
  await page.locator('#server-folder-pick').selectOption({ label: 'Staging' }); assert.equal(await quiet(), null);
  await page.locator('#server-name').fill('Gate'); await page.locator('#server-address').fill('10.20.0.30'); await page.locator('#server-submit').click();
  await page.locator('#server-check').waitFor({ state: 'visible' }); await settled(); await page.locator('#server-same').check();
  adding.folders = adding.folders.filter(folder => folder.id !== stagingID); replies.push({ status: 404, body: '' });
  await page.locator('#server-submit').click(); await sheetNotice('server-dialog').filter({ hasText: /./ }).waitFor(); await settled();
  assert.deepEqual(sent.at(-1), { protocol: 'ssh', name: 'Gate', address: '10.20.0.30', port: '22', fingerprint: print, folder: stagingID });
  assert.equal(await sheetNotice('server-dialog').textContent(), 'That folder was deleted meanwhile. Choose another, or No folder.', 'a folder deleted meanwhile is not said');
  assert.deepEqual(await page.locator('#server-folder-pick option').allTextContents(), ['No folder', 'Production']);
  assert.equal(await chosenFolder(), 'No folder'); assert.equal(await page.locator('#server-name').inputValue(), 'Gate', 'the refusal lost what was typed');
  adding.servers.push({ ...structuredClone(adding.servers.find(s => s.id === buildID)), id: gateID, name: 'Gate', accounts: [] });
  replies.push({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ id: gateID }) });
  await page.locator('#server-folder-pick').selectOption({ label: 'Production' }); await page.locator('#server-submit').click();
  await page.locator('#account-dialog').waitFor({ state: 'visible' }); await settled();
  assert.match(await page.locator('#account-lead').textContent(), /^Gate was added to Production\. Now the account people sign in as: /);
  assert.equal(await sheetNotice('account-dialog').textContent(), '', 'the sheet says twice that the server was added');
  assert.equal(sent.length, 2); assert.equal(sent[1].folder, productionID);
  if (await page.locator('#account-dialog').isVisible()) await page.locator('#account-cancel').click();
  await page.goto(config.Origin + '/servers'); await settled(); await page.locator('#servers .folder').first().waitFor();
  assert.equal(await productionToggle.getAttribute('aria-expanded'), 'true', 'the folder a server went into stayed closed');
  await page.unroute(config.Origin + '/api/servers/scan');
  await page.unroute(config.Origin + '/api/servers');
  for (const change of [l => { l.folders.push({ id: productionID, name: 'Again' }); }, l => { l.folders = []; }, l => { l.folders[0].extra = 'x'; }]) {
    const bad = structuredClone(withFolders); change(bad);
    await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(bad) }));
    await page.goto(config.Origin + '/servers'); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await page.locator('#servers .server-row').count(), 0, `the page showed folders it should refuse: ${JSON.stringify(bad.folders)}`);
    await page.unroute(config.Origin + '/api/servers');
  }
  await page.goto(config.Origin + '/'); await accessCard.waitFor(); await settled();

  stage = 'cards or list';
  // Cards or List: the Servers page lays the same servers out a line each,
  // with the same states and pages. The choice is kept with the account and
  // arrives with the page; Find and the folders work the same in the list;
  // nothing scrolls sideways at any width; a choice not saved is said.
  await page.goto(config.Origin + '/servers'); await settled(); await row('Build box').waitFor();
  const views = () => page.locator('#server-view .segment').evaluateAll(list => list.map(b => `${b.textContent}:${b.getAttribute('aria-pressed')}`));
  const rootView = () => page.evaluate(() => document.documentElement.dataset.servers ?? '');
  assert.deepEqual(await views(), ['Cards:true', 'List:false']); assert.equal(await rootView(), '');
  const cards = await page.locator('#servers .server-row').evaluateAll(list => list.map(r => ({
    id: r.dataset.server, name: r.querySelector('.record-name').textContent, state: r.querySelector('.server-state').textContent,
    accounts: r.querySelector('.server-accounts').textContent.match(/^(?:Account|\d+ accounts): (.*) · /)?.[1] ?? 'None yet' })));
  const viewSaved = view => page.waitForRequest(r => r.url() === config.Origin + '/api/preferences/servers' && r.method() === 'POST' && r.postData() === JSON.stringify({ view }));
  let said = viewSaved('list');
  await page.locator('#server-view').getByRole('button', { name: 'List', exact: true }).click();
  assert.equal((await (await said).response()).status(), 204);
  assert.deepEqual(await views(), ['Cards:false', 'List:true']); assert.equal(await rootView(), 'list');
  assert.equal(await page.locator('#servers .server-row').count(), 0, 'the cards stayed beside the list');
  assert.deepEqual(await page.locator('#servers .server-table thead th').allTextContents(), ['Server', 'Address', 'Kind', 'Accounts', 'State', 'Actions']);
  const lines = () => page.locator('#servers tr.server-line').evaluateAll(list => list.map(r => ({
    id: r.dataset.server, name: r.querySelector('.line-link').textContent, state: r.querySelector('.col-state .server-state').textContent, accounts: r.querySelector('.col-accounts').textContent })));
  assert.deepEqual(await lines(), cards, 'the list and the cards hold different servers');
  const buildLine = page.locator(`#servers tr.server-line[data-server="${buildID}"]`);
  assert.equal(await buildLine.locator('.col-kind').textContent(), 'Terminal (SSH)');
  assert.match(await buildLine.locator('.col-address').textContent(), /:22$/);
  assert.equal(await buildLine.locator('.col-address').textContent(), await buildLine.locator('.line-address').textContent());
  assert.equal(await buildLine.getByRole('link', { name: 'Edit', exact: true }).getAttribute('href'), `/servers/${buildID}`);
  assert.equal(await buildLine.getByRole('rowheader').locator('.line-link').getAttribute('href'), `/servers/${buildID}`);
  // Every column at a desk; on a phone the address and the state move under
  // the name, and the switch keeps its words for a screen reader.
  const shownCells = () => buildLine.locator('th, td').evaluateAll(list => list.filter(c => c.checkVisibility()).map(c => c.className));
  for (const [width, columns, sub] of [[1280, ['col-server', 'col-address', 'col-kind', 'col-accounts', 'col-state', 'col-actions'], false], [1024, ['col-server', 'col-accounts', 'col-state', 'col-actions'], true], [390, ['col-server', 'col-actions'], true]]) {
    await page.setViewportSize({ width, height: 1000 });
    assert.deepEqual(await shownCells(), columns, `the list showed other columns at ${width}px`);
    assert.equal(await buildLine.locator('.line-sub').isVisible(), sub, `the address under the name at ${width}px`);
    if (width === 390) assert(await buildLine.locator('.line-sub .line-state').isVisible(), 'the state did not move under the name on a phone');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `the list scrolled sideways at ${width}px`);
  }
  assert.deepEqual(await page.locator('#server-view .segment').evaluateAll(list => list.map(b => b.getAttribute('aria-pressed') + b.textContent)), ['falseCards', 'trueList']);
  await page.setViewportSize({ width: 1280, height: 1000 });
  // The choice arrives with the page itself.
  await page.reload(); await settled(); await buildLine.waitFor();
  assert.equal(await rootView(), 'list'); assert.deepEqual(await views(), ['Cards:false', 'List:true']);
  assert.equal(await page.locator('#servers .server-row').count(), 0);
  // Many servers in folders: each folder its own table, the columns the
  // same; Find hides lines, folders and tables with no match; a folder opens
  // and closes as with the cards.
  const many = structuredClone(list); const shelfID = 'b'.repeat(31) + 'c';
  many.folders = [{ id: shelfID, name: 'Shelf' }];
  for (let i = 0; i < 8; i++) many.servers.push({ ...structuredClone(many.servers.find(s => s.id === buildID)), id: 'e'.repeat(31) + i, name: `Rack ${i}`, hostname: `10.20.0.${60 + i}`, addresses: [`10.20.0.${60 + i}`], accounts: [], ...(i < 3 ? { folder: shelfID } : {}) });
  // With no folders the list is one table, which hides while nothing matches.
  const flat = structuredClone(many); flat.folders = []; for (const server of flat.servers) delete server.folder;
  await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(flat) }));
  await page.reload(); await settled(); await page.locator('#servers .server-table').waitFor();
  assert.equal(await page.locator('#servers .folder').count(), 0); assert.equal(await page.locator('#servers .server-table').count(), 1);
  await page.locator('#server-find').fill('nothing like it'); await page.waitForTimeout(100);
  assert(await page.locator('#server-find-none').isVisible(), 'nothing matching is not said');
  assert(await page.locator('#servers .server-table-wrap').isHidden(), 'an empty table stayed');
  await page.locator('#server-find').fill('rack 2'); await page.waitForTimeout(100);
  assert(await page.locator('#servers .server-table-wrap').isVisible()); assert.deepEqual(await page.locator('#servers tr.server-line:visible .line-link').allTextContents(), ['Rack 2']);
  await page.unroute(config.Origin + '/api/servers');
  await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(many) }));
  await page.reload(); await settled(); await page.locator('#servers .folder').first().waitFor();
  assert.deepEqual(await page.locator('#servers .folder-name').allTextContents(), ['Shelf', 'Other servers']);
  assert.deepEqual(await page.locator('#servers .folder-count').allTextContents(), ['3 servers', `${many.servers.length - 3} servers`]);
  assert.equal(await page.locator('#servers .folder[data-folder="s:' + shelfID + '"] tr.server-line').count(), 3);
  assert.equal(await page.locator('#servers .server-table').count(), 2);
  const widths = await page.locator('#servers .server-table thead tr').evaluateAll(list => list.map(r => [...r.cells].map(c => Math.round(c.getBoundingClientRect().width)).join(' ')));
  assert.equal(new Set(widths).size, 1, `the folders' columns do not line up: ${widths.join(' / ')}`);
  assert(await page.locator('#server-find-row').isVisible(), 'Find is missing beside the list');
  const shownLines = () => page.locator('#servers tr.server-line:visible .line-link').allTextContents();
  await page.locator('#server-find').fill('rack 1'); await page.waitForTimeout(100);
  assert.deepEqual(await shownLines(), ['Rack 1']);
  assert(await page.locator('#servers .folder[data-other]').isHidden(), 'a folder with no match still shows');
  await page.locator('#server-find').fill('10.20.0.65'); await page.waitForTimeout(100);
  assert.deepEqual(await shownLines(), ['Rack 5']);
  assert(await page.locator('#servers .folder[data-folder="s:' + shelfID + '"]').isHidden());
  await page.locator('#server-find').fill('nothing like it'); await page.waitForTimeout(100);
  assert(await page.locator('#server-find-none').isVisible(), 'nothing matching is not said');
  assert.equal(await page.locator('#servers .server-table-wrap:visible').count(), 0, 'an empty table stayed');
  await page.locator('#server-find').fill(''); await page.waitForTimeout(100);
  assert.equal(await page.locator('#servers tr.server-line:visible').count(), many.servers.length);
  const shelfToggle = page.locator('#servers .folder[data-folder="s:' + shelfID + '"] .folder-toggle');
  await shelfToggle.click(); assert.equal(await shelfToggle.getAttribute('aria-expanded'), 'false');
  assert(await page.locator('#servers .folder[data-folder="s:' + shelfID + '"] .folder-body').isHidden(), 'a closed folder still shows its table');
  await shelfToggle.click(); assert(await page.locator('#servers .folder[data-folder="s:' + shelfID + '"] .folder-body').isVisible());
  await page.unroute(config.Origin + '/api/servers');
  // A choice not saved is said, and lasts on this page.
  await page.route(config.Origin + '/api/preferences/servers', route => route.fulfill({ status: 503, body: '' }));
  await page.reload(); await settled(); await buildLine.waitFor();
  await page.locator('#server-view').getByRole('button', { name: 'Cards', exact: true }).click();
  await page.locator('#notice').filter({ hasText: /^The view was not saved: it lasts until you leave this page.$/ }).waitFor();
  assert.equal(await page.locator('#servers .server-row').count(), cards.length); assert.deepEqual(await views(), ['Cards:true', 'List:false']);
  await page.unroute(config.Origin + '/api/preferences/servers');
  await page.reload(); await settled(); await buildLine.waitFor();
  assert.equal(await rootView(), 'list', 'a choice the server refused was kept');
  // And back to cards, kept.
  said = viewSaved('cards');
  await page.locator('#server-view').getByRole('button', { name: 'Cards', exact: true }).click();
  assert.equal((await (await said).response()).status(), 204);
  await page.reload(); await settled(); await row('Build box').waitFor();
  assert.equal(await rootView(), ''); assert.equal(await page.locator('#servers table').count(), 0);
  assert.deepEqual(await views(), ['Cards:true', 'List:false']);
  await page.goto(config.Origin + '/'); await accessCard.waitFor(); await settled();

  stage = 'a refused key';
  // A server that does not take the key: the session page says why, in words
  // that point at its line, rather than only that it closed.
  const refuseKeys = on => page.request.post(`${config.Origin}/__fixture/refuse-keys?on=${on ? 1 : 0}`, { headers: { 'X-Fixture-Control': config.Control } });
  assert.equal((await refuseKeys(true)).status(), 204);
  const [refused] = await Promise.all([page.waitForEvent('popup'), connect.click()]);
  refused.on('pageerror', error => errors.push(error.name));
  await refused.locator('#notice').filter({ hasText: /^The server did not accept the account’s key: its line is not on the server yet, or there is no such account there. Your administrator can check it on the server’s page.$/ }).waitFor();
  // It never started: the drawing stays over the reason in red, the server
  // too, with its stop at the server's door and nothing left over beside it.
  // It moves, for about a minute, and nothing covers the way on.
  await refused.locator('#reconnect').waitFor();
  const broke = await refused.evaluate(() => {
    const at = selector => { const r = document.querySelector(selector).getBoundingClientRect(); return { top: r.top, bottom: r.bottom }; };
    const colour = (selector, from) => { const probe = document.createElement('i'); probe.style.color = `var(--${from})`; document.querySelector('.opening').append(probe); const want = getComputedStyle(probe).color; probe.remove(); return getComputedStyle(document.querySelector(selector)).stroke === want; };
    const screen = document.querySelector('.opening');
    return { ...screen.dataset, art: at('.opening-art'), word: at('.opening-word'), notice: at('#notice'), again: at('#reconnect'), red: colour('.opening-stop', 'insecure') && getComputedStyle(screen).getPropertyValue('--tool') === getComputedStyle(screen).getPropertyValue('--insecure'), said: [...screen.querySelectorAll('p')].filter(line => line.checkVisibility()).length,
      came: getComputedStyle(screen).getPropertyValue('--made').trim(), loops: screen.getAnimations({ subtree: true }).filter(a => a.animationName).map(a => a.effect.getComputedTiming().endTime) };
  });
  assert.deepEqual([broke.state, broke.made, broke.red, broke.said, broke.came], ['failed', '3', true, 0, '1'], 'the way that broke is not drawn as broken');
  assert(broke.loops.length > 0 && broke.loops.every(end => end < 70_000), `the drawing stands still, or never does: ${broke.loops}`);
  assert(broke.word.bottom < broke.notice.top && broke.notice.bottom <= broke.again.top && broke.art.top >= 0, `the reason and the drawing meet: ${JSON.stringify(broke)}`);
  // On a phone on its side the reason, long as it is, and the way on still fit.
  await refused.setViewportSize({ width: 667, height: 375 });
  const turned = await refused.evaluate(() => ['.opening-word', '#notice', '#reconnect'].map(selector => { const r = document.querySelector(selector).getBoundingClientRect(); return [r.top, r.bottom]; }));
  assert(turned[0][0] >= 0 && turned[0][1] < turned[1][0] && turned[1][1] <= turned[2][0] && turned[2][1] <= 375, `a low screen cuts the end off: ${JSON.stringify(turned)}`);
  await refused.close();
  assert.equal((await refuseKeys(false)).status(), 204);
  stage = 'a server that is off';
  // A server nobody reaches is told as that, not only as a closed session.
  const serversOff = on => page.request.post(`${config.Origin}/__fixture/servers-off?on=${on ? 1 : 0}`, { headers: { 'X-Fixture-Control': config.Control } });
  assert.equal((await serversOff(true)).status(), 204);
  const [off] = await Promise.all([page.waitForEvent('popup'), connect.click()]);
  off.on('pageerror', error => errors.push(error.name));
  await off.locator('#notice').filter({ hasText: /^The server could not be reached, or it refused the connection\.$/ }).waitFor();
  assert.equal(await off.locator('.opening').getAttribute('data-state'), 'failed');
  assert.deepEqual(await off.evaluate(() => [document.querySelector('.opening').dataset.made, getComputedStyle(document.querySelector('.opening-knock')).display === 'none']), ['3', false]);
  await off.close();
  assert.equal((await serversOff(false)).status(), 204);
  stage = 'a worker Keybash could not start';
  // The fault is Keybash's own: the page says so, and the drawing's red is our
  // own stop, home at the end of the word, with the server left asleep.
  const workerOff = on => page.request.post(`${config.Origin}/__fixture/worker-off?on=${on ? 1 : 0}`, { headers: { 'X-Fixture-Control': config.Control } });
  assert.equal((await workerOff(true)).status(), 204);
  const [ours] = await Promise.all([page.waitForEvent('popup'), connect.click()]);
  ours.on('pageerror', error => errors.push(error.name));
  await ours.locator('#notice').filter({ hasText: /^Keybash could not start this session: the fault is in Keybash itself, not in the server, and no password or key was used\. Your administrator can see this\.$/ }).waitFor();
  assert.deepEqual(await ours.evaluate(() => { const o = document.querySelector('.opening'); return [o.dataset.state, o.dataset.made, getComputedStyle(document.querySelector('.opening-knock')).display]; }), ['failed', '2', 'none']);
  await ours.close();
  assert.equal((await workerOff(false)).status(), 204);
  stage = 'a changed identity';
  // A server that shows another identity than its approved one is named so,
  // and nothing was used on it.
  const identityChanged = on => page.request.post(`${config.Origin}/__fixture/identity-changed?on=${on ? 1 : 0}`, { headers: { 'X-Fixture-Control': config.Control } });
  assert.equal((await identityChanged(true)).status(), 204);
  const [changed] = await Promise.all([page.waitForEvent('popup'), connect.click()]);
  changed.on('pageerror', error => errors.push(error.name));
  await changed.locator('#notice').filter({ hasText: /^This server now shows a different identity, so Keybash did not sign in and used no password or key\. Your administrator can see this and has to check it\.$/ }).waitFor();
  await changed.close();
  assert.equal((await identityChanged(false)).status(), 204);

  stage = 'the opening screen';
  // On a slow network the tab shows the opening screen from its first paint,
  // with no script yet: the wordmark and the way, no lab sign-in, no tools.
  // After five seconds it says what it waits for.
  let letGo; const held = new Promise(resolve => { letGo = resolve; });
  await context.route(config.Origin + '/app.mjs', async route => { await held; await route.continue(); });
  const [terminal] = await Promise.all([page.waitForEvent('popup'), connect.click()]);
  await terminal.locator('.opening-title').filter({ hasText: /^Connecting$/ }).waitFor();
  // The page paints once its styles are here, so nothing is judged before that.
  await terminal.waitForFunction(() => [...document.querySelectorAll('link[rel=stylesheet]')].every(link => link.sheet));
  const seen = selector => terminal.locator(selector).evaluate(el => el.checkVisibility({ visibilityProperty: true }));
  assert(await terminal.locator('#login-panel').isHidden(), 'the lab’s sign-in shows while a session opens');
  assert(!(await seen('.tools')), 'the bar offers tools before there is a session');
  assert.deepEqual(await terminal.evaluate(() => { const o = document.querySelector('.opening'), r = o.getBoundingClientRect(), w = document.querySelector('.work').getBoundingClientRect(), a = document.querySelector('.opening-art').getBoundingClientRect(); return [o.dataset.made, o.dataset.state, r.width === w.width && r.height === w.height, a.width > 300 && a.top > w.top, getComputedStyle(document.documentElement).colorScheme !== '', document.documentElement.scrollWidth <= innerWidth]; }), ['1', undefined, true, true, true, true]);
  // The wait is set and read in one step, its clock held, so a slow computer
  // cannot run past it between the two.
  const waited = (made, ms) => terminal.evaluate(([made, ms]) => {
    document.querySelector('.opening').dataset.made = made;
    if (ms !== null) for (const a of document.getAnimations()) if (a.animationName === 'opening-say') { a.pause(); a.currentTime = ms; }
    return ['.opening-net', '.opening-server'].filter(s => document.querySelector(s).checkVisibility({ visibilityProperty: true }));
  }, [made, ms]);
  assert.deepEqual(await waited('1', 4900), [], 'a short wait is called long');
  assert.deepEqual(await waited('1', 5100), ['.opening-net'], 'a long wait does not say what it waits for');
  assert.deepEqual(await waited('3', null), [], 'the server’s own wait is not timed anew');
  assert.deepEqual(await waited('3', 5100), ['.opening-server'], 'a long wait for the server does not say so');
  // The way is one whole line, never dashes, and all of it is lit from the
  // moment the server is awaited.
  assert.deepEqual(await terminal.evaluate(() => { const o = document.querySelector('.opening'), was = o.dataset.made, lit = ['1', '2', '3', '4'].map(made => { o.dataset.made = made; return Number(getComputedStyle(o).getPropertyValue('--made')); }); o.dataset.made = was; return [lit[0] > 0 && lit[0] < lit[1] && lit[1] < 1, lit[2], lit[3], getComputedStyle(document.querySelector('.opening-way')).strokeDasharray]; }), [true, 1, 1, 'none'], 'the way to the server is drawn in part');
  await waited('1', 5100);
  // A phone, and one on its side: the drawing and both lines fit.
  for (const size of [{ width: 390, height: 844 }, { width: 844, height: 390 }]) {
    await terminal.setViewportSize(size);
    assert.deepEqual(await terminal.evaluate(() => { const w = document.querySelector('.work').getBoundingClientRect(); return ['.opening-word', '.opening-title', '.opening-how', '.opening-net'].filter(s => { const r = document.querySelector(s).getBoundingClientRect(); return !(r.height >= 10 && r.top >= w.top && r.bottom <= w.bottom && r.left >= 0 && r.right <= innerWidth); }); }), [], `the opening screen does not fit at ${size.width}`);
  }
  await terminal.setViewportSize({ width: 1280, height: 900 });
  letGo();

  stage = 'terminal';
  terminal.on('pageerror', error => errors.push(error.name)); terminal.on('response', listen);
  terminal.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) external.push('external request'); });
  await terminal.waitForFunction(() => document.title === 'Build box · Keybash');
  assert.equal(await terminal.locator('#tab-name').textContent(), 'deploy@Build box');
  await terminal.locator('#status').filter({ hasText: /^Connected$/ }).waitFor();
  await context.unroute(config.Origin + '/app.mjs');
  // It leaves at once, and named the server and the account on the way.
  assert(await seen('.tools'), 'the tools stayed away'); await terminal.waitForFunction(() => document.querySelector('.opening').hidden, null, { timeout: 2000 });
  assert.deepEqual(await terminal.locator('.opening > p').evaluateAll(lines => lines.slice(0, 2).map(line => line.textContent)), ['Connecting to Build box', 'as deploy · SSH']);
  await terminal.locator('.xterm-helper-textarea').focus(); await terminal.keyboard.type('account-key-echo');
  await terminal.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('account-key-echo'));
  // The key worked once, so its account says it is on the server.
  await page.goto(`${config.Origin}/servers/${buildID}`); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await card('deploy').locator('.account-state').textContent(), 'Set up');
  assert.deepEqual(await card('deploy').locator('.server-account-actions button').allTextContents(), ['Remove']);

  stage = 'replace the key';
  // The key is changed on the account's own page, which the card's Edit opens.
  await card('deploy').getByRole('link', { name: 'Edit', exact: true }).click();
  await page.waitForURL(`${config.Origin}/accounts/${deployID}`); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'deploy'); assert.equal(await page.locator('#back-link').textContent(), 'Accounts');
  const signIn = page.locator('#account-view-card .signin-card');
  assert.equal(await signIn.locator('.account-state').textContent(), 'Set up');
  assert.deepEqual(await signIn.locator('.record-actions button').allTextContents(), ['Replace key', 'Use a password instead']);
  // Replacing asks first and shows no line until a new key exists.
  await signIn.getByRole('button', { name: 'Replace key', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-title').textContent(), 'Replace the key for deploy?');
  assert(await page.locator('#key-steps').isHidden(), 'replacing showed a line before a new key existed');
  assert(await page.locator('#key-system').isHidden(), 'replacing offered a system before there was a line');
  assert.deepEqual(await page.locator('#key-dialog .dialog-actions button:visible').allTextContents(), ['Cancel', 'Make the new key']);
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  assert.equal(await signIn.locator('.account-state').textContent(), 'Set up', 'Cancel made a key');
  // The new key waits beside the current one, which goes on working.
  await signIn.getByRole('button', { name: 'Replace key', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  await page.locator('#key-make').click(); await page.locator('#key-title').filter({ hasText: /^Switch deploy to the new key$/ }).waitFor(); await settled();
  assert.equal(await sheetNotice('key-dialog').textContent(), '', 'the sheet repeated its own lead as a notice');
  assert.equal(await page.locator('#key-step-run').textContent(), 'Add the new key’s line, once:');
  const nextKey = await page.locator('#key-command').textContent(); assert.match(nextKey, keyLine); assert.notEqual(nextKey, firstKey);
  assert.deepEqual(await page.locator('#key-dialog .dialog-actions button:visible').allTextContents(), ['Discard the new key', 'Later', 'Use the new key']);
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  assert.equal(await signIn.locator('.account-state').textContent(), 'New key waiting');
  // A waiting key can be dropped; the current one stays.
  await signIn.getByRole('button', { name: 'Switch to the new key', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#key-command').textContent(), nextKey, 'the sheet showed another key than the one waiting');
  await page.locator('#key-keep').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^The new key was destroyed\. The current one stays\.$/ }).waitFor(); await settled();
  assert.equal(await signIn.locator('.account-state').textContent(), 'Set up');
  // Switching makes the new key the one used: the account asks for its first
  // session again, and the open terminal goes on.
  await signIn.getByRole('button', { name: 'Replace key', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  await page.locator('#key-make').click(); await page.locator('#key-title').filter({ hasText: /^Switch deploy to the new key$/ }).waitFor(); await settled();
  const usedKey = await page.locator('#key-command').textContent(); assert.notEqual(usedKey, nextKey);
  await page.locator('#key-switch').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^deploy uses the new key now\. The old key is destroyed: its line can come off the server\.$/ }).waitFor(); await settled();
  assert.equal(await signIn.locator('.account-state').textContent(), 'Not set up yet');
  await page.goto(`${config.Origin}/servers/${buildID}`); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await card('deploy').locator('.account-state').textContent(), 'Not set up yet');
  await card('deploy').getByRole('button', { name: 'Put the key on the server', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#key-command').textContent(), usedKey, 'the switch did not make the new key the one used');
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await terminal.locator('.xterm-helper-textarea').focus(); await terminal.keyboard.type('after-switch');
  await terminal.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('after-switch'));

  stage = 'change the kind';
  // ADR 0018. A password account on terminals alone becomes a key account
  // through a key that waits beside the password; a key account becomes a
  // password account at once, and its key is destroyed.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  await page.locator('#new-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  if (await page.locator('#account-kind').isVisible()) await page.locator('#account-kind [data-kind=password]').click();
  await page.locator('#account-user').fill('ops'); await page.locator('#account-secret').fill(config.SharedPassword); await page.locator('#account-servers .pick-server').filter({ has: page.locator('strong', { hasText: /^Build box$/ }) }).locator('input').check();
  await page.locator('#account-submit').click(); await page.waitForURL(/\/accounts\/[a-f0-9]{32}$/); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  const opsSignIn = page.locator('#account-view-card .signin-card');
  assert.equal(await opsSignIn.locator('.record-name').textContent(), 'Password');
  assert.deepEqual(await opsSignIn.locator('.record-actions button').allTextContents(), ['Change password', 'Use a key instead']);
  // Asked first, with no line until the key exists.
  await opsSignIn.getByRole('button', { name: 'Use a key instead', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-title').textContent(), 'Use a key for ops instead?');
  assert.equal(await page.locator('#key-lead').textContent(), 'Keybash makes a key. The password keeps working until you switch, so nobody is cut off. Then Keybash forgets the password.');
  assert(await page.locator('#key-steps').isHidden() && await page.locator('#key-system').isHidden(), 'the sheet showed a line before the key existed');
  assert.deepEqual(await page.locator('#key-dialog .dialog-actions button:visible').allTextContents(), ['Cancel', 'Make the key']);
  await page.locator('#key-make').click(); await page.locator('#key-title').filter({ hasText: /^Switch ops to the key$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#key-lead').textContent(), 'The password keeps working until you switch.');
  assert.equal(await page.locator('#key-step-run').textContent(), 'Add the key’s line, once:');
  assert.equal(await page.locator('#key-step-end').textContent(), 'Then use the key. Keybash forgets the password.');
  const opsKey = await page.locator('#key-command').textContent(); assert.match(opsKey, new RegExp(keyLine.source.replaceAll('deploy', 'ops')));
  assert.deepEqual(await page.locator('#key-dialog .dialog-actions button:visible').allTextContents(), ['Keep the password', 'Later', 'Use the key']);
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  assert.equal(await opsSignIn.locator('.account-state').textContent(), 'Key waiting');
  assert.deepEqual(await opsSignIn.locator('.record-actions button').allTextContents(), ['Switch to the key', 'Change password']);
  // Keeping the password destroys the key; making one again and switching
  // forgets the password.
  await opsSignIn.getByRole('button', { name: 'Switch to the key', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  await page.locator('#key-keep').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^The key was destroyed\. The password stays\.$/ }).waitFor(); await settled();
  assert.equal(await opsSignIn.locator('.account-state-none').count(), 1, 'a dropped key still shows');
  await opsSignIn.getByRole('button', { name: 'Use a key instead', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' });
  await page.locator('#key-make').click(); await page.locator('#key-title').filter({ hasText: /^Switch ops to the key$/ }).waitFor(); await settled();
  const opsUsed = await page.locator('#key-command').textContent(); assert.notEqual(opsUsed, opsKey);
  await page.locator('#key-switch').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^ops uses the key now\. Keybash has forgotten the password\.$/ }).waitFor(); await settled();
  assert.equal(await opsSignIn.locator('.record-name').textContent(), 'Key');
  assert.equal(await opsSignIn.locator('.account-state').textContent(), 'Not set up yet');
  assert.deepEqual(await opsSignIn.locator('.record-actions button').allTextContents(), ['Put the key on the server', 'Replace key', 'Use a password instead']);
  // Back to a password, at once, said before it is sent.
  await opsSignIn.getByRole('button', { name: 'Use a password instead', exact: true }).click(); await page.locator('#secret-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#secret-title').textContent(), 'Use a password for ops?');
  assert.equal(await page.locator('#secret-lead').textContent(), 'Type the password ops has on Build box. Keybash uses it from the next session on and destroys the key at once; open sessions stay.');
  assert.equal(await page.locator('#secret-label').textContent(), 'The password ops has'); assert.equal(await page.locator('#secret-submit').textContent(), 'Use the password');
  await page.locator('#secret-new').fill(config.SharedPassword); await page.locator('#secret-submit').click(); await page.locator('#secret-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^Keybash signs in as ops on Build box with the password from now on\. The key is destroyed: its line can come off the server\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#secret-new').inputValue(), '', 'the typed password stayed on the page');
  assert.equal(await opsSignIn.locator('.record-name').textContent(), 'Password');
  assert.deepEqual(await opsSignIn.locator('.record-actions button').allTextContents(), ['Change password', 'Use a key instead']);
  // Change password is the same sheet in its own words.
  await opsSignIn.getByRole('button', { name: 'Change password', exact: true }).click(); await page.locator('#secret-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#secret-title').textContent(), 'New password for ops'); assert.equal(await page.locator('#secret-submit').textContent(), 'Save the password');
  await page.locator('#secret-cancel').click(); await page.locator('#secret-dialog').waitFor({ state: 'hidden' });
  // The record says which way each change went.
  await page.locator('.rail-item[data-page=activity]').click(); await page.waitForURL(config.Origin + '/activity'); await page.locator('.activity-entry').first().waitFor(); await settled();
  assert.deepEqual((await page.locator('.activity-sentence').allTextContents()).slice(0, 5), ['alice switched ops on Build box from its key to a password', 'alice switched ops on Build box from its password to a key',
    'alice made a key to replace the password of ops on Build box', 'alice dropped the waiting key of ops on Build box, which keeps its password', 'alice made a key to replace the password of ops on Build box']);
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  await page.locator('#account-list .account-row', { hasText: 'ops' }).getByRole('link', { name: 'Edit', exact: true }).click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#account-remove').click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  await page.locator('#confirm-delete').click(); await page.waitForURL(config.Origin + '/accounts'); await page.locator('#notice').filter({ hasText: /^ops was removed\.$/ }).waitFor(); await settled();
  await page.goto(`${config.Origin}/servers/${buildID}`); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual(await page.locator('.server-account-name').allTextContents(), ['deploy']);
  await terminal.locator('.xterm-helper-textarea').focus(); await terminal.keyboard.type('after-kinds');
  await terminal.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('after-kinds'));

  stage = 'a Windows server';
  // Marked Windows, the server's key steps start in PowerShell; the shell
  // stays one click away.
  await page.locator('#server-system').click(); await page.locator('#system-dialog').waitFor({ state: 'visible' });
  await page.locator('#system-grid').getByRole('button', { name: 'Windows', exact: true }).click(); await page.locator('#system-dialog').waitFor({ state: 'hidden' }); await settled();
  await card('deploy').getByRole('button', { name: 'Put the key on the server', exact: true }).click(); await page.locator('#key-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#key-system [aria-pressed=true]').textContent(), 'Windows', 'a server marked Windows started with the shell');
  assert.equal(await page.locator('#key-command').textContent(), windowsKey(usedKey));
  await page.locator('#key-system [data-system=posix]').click();
  assert.equal(await page.locator('#key-command').textContent(), usedKey);
  await page.locator('#key-close').click(); await page.locator('#key-dialog').waitFor({ state: 'hidden' });

  stage = 'remove the account';
  // Removing it asks first; then nobody signs in as it, and the open session ends.
  await card('deploy').getByRole('button', { name: 'Remove', exact: true }).click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Remove this account?'); assert.equal(await page.locator('#delete-name').textContent(), 'deploy on Build box');
  assert.equal(await page.locator('#confirm-delete').textContent(), 'Remove');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^deploy on Build box was removed\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('.server-account').count(), 0); await page.locator('#accounts .empty-state').waitFor();
  await terminal.locator('#notice').filter({ hasText: /^This server, its account or your access to it changed, so this session ended\.$/ }).waitFor();
  // In place of the terminal the drawing is back: the stop goes home into the
  // word, the server sleeps, and nothing is red. Pointing at Connect again
  // wakes it. It moves for about a minute, and not at all when that is unwanted.
  await terminal.waitForFunction(() => { const o = document.querySelector('.opening'); return o.checkVisibility() && o.dataset.state === 'closed' && !('lit' in o.dataset); });
  const home = () => terminal.evaluate(() => { const o = document.querySelector('.opening'), css = getComputedStyle(o); return [css.getPropertyValue('--made').trim(), css.getPropertyValue('--tool') === css.getPropertyValue('--insecure'), css.opacity, [...o.querySelectorAll('p')].some(line => line.checkVisibility())]; });
  await terminal.mouse.move(5, 5);
  assert.deepEqual(await home(), ['0', false, '1', false], 'a closed session does not show its way home');
  const sleeping = await terminal.evaluate(() => { const at = s => document.querySelector(s).getBoundingClientRect(), loops = document.querySelector('.opening').getAnimations({ subtree: true }).filter(a => a.animationName).map(a => a.effect.getComputedTiming().endTime); return { over: at('.opening-word').bottom < at('#notice').top && at('#notice').bottom <= at('#reconnect').top, loops, cleared: !document.querySelector('.xterm-rows')?.textContent.includes('after-kinds') }; });
  assert(sleeping.over && sleeping.cleared && sleeping.loops.length > 0 && sleeping.loops.every(end => end < 70_000), `the closed page: ${JSON.stringify(sleeping)}`);
  await terminal.locator('#reconnect').hover();
  assert.equal((await home())[0], '1', 'pointing at Connect again does not light the way');
  await terminal.emulateMedia({ reducedMotion: 'reduce' });
  assert.equal(await terminal.evaluate(() => document.querySelector('.opening').getAnimations({ subtree: true }).length), 0, 'the drawing moves where motion is unwanted');
  await terminal.emulateMedia({ reducedMotion: null });
  // Connect again finds it closed: one page that names nothing and leads back
  // to Your servers.
  await Promise.all([terminal.waitForEvent('load'), terminal.locator('#reconnect').click()]);
  await terminal.locator('h1').filter({ hasText: /^This server is not open to you$/ }).waitFor();
  assert.equal(await terminal.locator('script').count(), 0, 'the closed page runs a script');
  assert.doesNotMatch(await terminal.content(), new RegExp(`${deployID}|Build box|deploy`), 'the closed page names the account');
  await Promise.all([terminal.waitForURL(config.Origin + '/'), terminal.getByRole('link', { name: 'Back to your servers', exact: true }).click()]);
  await terminal.locator('#access-panel').waitFor({ state: 'visible' });
  await Promise.all(answers); await terminal.close(); // its answers are read while it is open
  assert.equal((await page.request.get(`${config.Origin}/remote/ssh/${deployID}`)).status(), 404, 'a removed account still opened a page');
  // Every OpenSSH private key's body begins with this (base64 of openssh-key-v1).
  assert.doesNotMatch(await page.content(), /b3BlbnNzaC1rZXktdjE/, 'the page held a private key');

  stage = 'remove the server';
  await page.locator('#server-remove').click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Remove this server?');
  await page.locator('#confirm-delete').click(); await page.waitForURL(config.Origin + '/servers'); await page.locator('#notice').filter({ hasText: /^Build box was removed\.$/ }).waitFor(); await settled();
  assert.equal(await row('Build box').count(), 0, 'the server was not removed');
  page.off('response', listen);

  stage = 'desktop: refused';
  await page.locator('#add-server').click(); await page.locator('#server-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#server-port').inputValue(), '22');
  await page.locator('#server-kind [data-protocol=rdp]').click();
  assert.equal(await page.locator('#server-port').inputValue(), '3389', 'choosing a desktop did not offer its port');
  assert.equal(await page.locator('#server-port-label').textContent(), 'RDP port');
  // A desktop starts as Windows; a chosen picture outlasts changing the kind.
  assert.equal(await page.locator('#server-mark-name').textContent(), 'Picture on its cards: Windows. Choose', 'a desktop did not start as Windows');
  await page.locator('#server-mark').click(); assert.equal(await page.locator('#server-marks [aria-pressed=true]').getAttribute('title'), 'Windows');
  await page.locator('#server-marks').getByRole('button', { name: 'Server', exact: true }).click();
  assert(await page.locator('#server-marks').isHidden(), 'choosing a picture left the pictures open');
  await page.locator('#server-kind [data-protocol=ssh]').click(); await page.locator('#server-kind [data-protocol=rdp]').click();
  assert.equal(await page.locator('#server-mark-name').textContent(), 'Picture on its cards: Server. Choose', 'changing the kind undid a chosen picture');
  await page.locator('#server-name').fill('Desk'); await page.locator('#server-address').fill('10.20.0.9'); await page.locator('#server-submit').click();
  await sheetNotice('server-dialog').filter({ hasText: /No RDP server answered there/ }).waitFor(); await settled();
  assert(await page.locator('#server-paste').isHidden(), 'a server that did not answer moved on to comparing');

  stage = 'desktop: add with the console line';
  await page.locator('#server-address').fill('10.20.0.8'); await page.locator('#server-submit').click();
  await page.locator('#server-paste').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#server-check').isHidden(), 'a desktop showed the SSH comparison');
  assert.match(await page.locator('#server-command').textContent(), /Win32_TSGeneralSetting.*SHA256/s);
  // The command's own Copy copies it whole and says so on itself, not under the sheet.
  await page.locator('#server-copy').click(); await page.waitForFunction(() => copiedText.length === 1); await settled();
  assert.equal(await page.evaluate(() => copiedText[0]), await page.locator('#server-command').textContent(), 'Copy took other text than its command');
  assert.equal(await page.locator('#server-copy .copy-label').textContent(), 'Copied'); assert.equal(await sheetNotice('server-dialog').textContent(), '', 'the copy was said under the sheet');
  await page.waitForFunction(() => document.querySelector('#server-copy .copy-label').textContent === 'Copy', undefined, { timeout: 5000 });
  assert.doesNotMatch(await page.locator('#server-dialog').textContent(), /SHA256:[a-f0-9]{64}/, 'the page showed the fingerprint it asks for');
  await page.locator('#server-submit').click(); await sheetNotice('server-dialog').filter({ hasText: /Paste the whole line/ }).waitFor(); await settled();
  await page.locator('#server-answer').fill(config.Renewed); await page.locator('#server-submit').click();
  await sheetNotice('server-dialog').filter({ hasText: /not what the server shows/ }).waitFor(); await settled();
  assert.equal(await row('Desk').count(), 0, 'a desktop was added with a line that differs');
  // As pasted: a terminal's capitals and spaces do not matter.
  await page.locator('#server-answer').fill(`  ${config.Desktop.toUpperCase()} `); await page.locator('#server-submit').click();
  await page.locator('#account-dialog').waitFor({ state: 'visible' }); await settled();
  const deskPath = new URL(page.url()).pathname; assert.match(deskPath, /^\/servers\/[a-f0-9]{32}$/);
  // A desktop takes a password alone.
  assert(await page.locator('#account-kind').isHidden(), 'a desktop offered a key');
  assert(await page.locator('#account-secret-field').isVisible(), 'a desktop did not ask for its password');
  assert.match(await page.locator('#account-kind-hint').textContent(), /^A desktop signs in with a password\. Typed once here/);
  assert.equal(await page.locator('#account-submit').textContent(), 'Save the password');
  await page.locator('#account-cancel').click(); await page.locator('#account-dialog').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#server-system-now').textContent(), 'Server', 'the picture chosen when adding was not saved');
  assert.match(await page.locator('#server-card').textContent(), /Certificate until/);
  assert.equal(await page.locator('#server-card .server-state').textContent(), 'Ready');
  assert(await page.locator('#attention').isHidden(), 'a new desktop raised an alarm');

  stage = 'desktop: Windows renews';
  console.log('KB_RENEW');
  await page.goto(config.Origin + '/servers'); await row('Desk').waitFor(); await settled();
  for (let tries = 0; tries < 50 && await page.locator('#attention').isHidden(); tries++) { await page.waitForTimeout(200); await page.reload(); await settled(); await row('Desk').waitFor(); }
  assert.match(await page.locator('#attention-text').textContent(), /^Desk shows a different certificate\. Nobody can connect to it until you check it\.$/);
  assert.equal(await page.locator('#rail-attention').textContent(), '1');
  assert.equal(await row('Desk').locator('.server-state').textContent(), 'Identity changed');
  // Every page says so, with the way to the Servers page, before that page
  // asks the servers again: held here, as a slow answer would hold it.
  let releaseServers; const serversHeld = new Promise(resolve => { releaseServers = resolve; });
  await page.route(config.Origin + '/api/servers', async route => { await serversHeld; await route.continue(); });
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users');
  await page.locator('#attention').waitFor({ state: 'visible' }); assert(await page.locator('#attention-open').isVisible(), 'no way from the alarm to the Servers page');
  const answered = page.waitForResponse(config.Origin + '/api/servers'); releaseServers(); await answered;
  await page.unroute(config.Origin + '/api/servers'); await settled();
  assert(await page.locator('#attention-open').isVisible(), 'the way to the Servers page went once the servers were asked again');
  await page.locator('#attention-open').click(); await page.waitForURL(config.Origin + '/servers'); await row('Desk').waitFor(); await settled();
  assert(await page.locator('#attention').isVisible() && await page.locator('#attention-open').isHidden(), 'the Servers page lost its alarm or offered a way to itself');

  stage = 'desktop: accept with the console line';
  await row('Desk').getByRole('button', { name: 'Check identity', exact: true }).click(); await page.locator('#identity-paste').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#identity-now').textContent(), 'A different certificate.');
  assert.doesNotMatch(await page.locator('#identity-dialog').textContent(), new RegExp(config.Renewed.slice(7)), 'the page showed the new fingerprint');
  await page.locator('#identity-answer').fill(config.Desktop); await page.locator('#identity-submit').click();
  await sheetNotice('identity-dialog').filter({ hasText: /not what the server shows/ }).waitFor(); await settled();
  assert(await page.locator('#identity-dialog').isVisible(), 'a line that differs closed the dialog');
  await page.locator('#identity-answer').fill(config.Renewed); await page.locator('#identity-submit').click();
  await page.locator('#identity-dialog').waitFor({ state: 'hidden' }); await settled();
  await page.locator('#notice').filter({ hasText: /^New identity pinned for Desk\./ }).waitFor();
  assert.equal(await row('Desk').locator('.server-state').textContent(), 'Ready');
  assert(await page.locator('#attention').isHidden() && await page.locator('#rail-attention').isHidden(), 'the alarm outlived the check');

  stage = 'desktop: move it';
  // A desktop moves the same way. A different certificate at the new address
  // asks for the line from its own screen, and the page never shows the
  // print it asks for; a line that differs keeps the sheet where it was.
  await page.goto(config.Origin + deskPath); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#server-edit').click(); await page.locator('#edit-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#edit-port-label').textContent(), 'RDP port');
  await page.locator('#edit-address').fill('10.20.0.28'); await page.locator('#edit-submit').click();
  await page.locator('#edit-paste').waitFor({ state: 'visible' }); await settled();
  assert.deepEqual(await editSays(), [false, false, true, 'Compare and save']);
  assert(await page.locator('#edit-verify').isChecked() && await page.locator('#edit-verify-choice').isVisible(), 'the check was not chosen from the start');
  assert.doesNotMatch(await page.locator('#edit-dialog').textContent(), new RegExp(config.Elsewhere.slice(7)), 'the page showed the fingerprint it asks for');
  await page.locator('#edit-answer').fill(config.Renewed); await page.locator('#edit-submit').click();
  await sheetNotice('edit-dialog').filter({ hasText: /not what the server shows/ }).waitFor(); await settled();
  assert(await page.locator('#edit-paste').isVisible() && await page.locator('#edit-answer').inputValue() === config.Renewed, 'a line that differs started the comparison over');
  // Unticked, it says what that risks, and the answer to the last line goes.
  await page.locator('#edit-verify').uncheck();
  assert(await page.locator('#edit-steps').isHidden() && await page.locator('#edit-unchecked').isVisible(), 'unticking the check did not say what it risks');
  assert.equal(await page.locator('#edit-submit').textContent(), 'Save without checking');
  assert.equal(await sheetNotice('edit-dialog').textContent(), '', 'the answer to the last line stayed');
  await page.locator('#edit-verify').check(); await page.locator('#edit-answer').fill(config.Elsewhere); await page.locator('#edit-submit').click();
  await page.locator('#edit-dialog').waitFor({ state: 'hidden' }); await settled();
  assert.equal(await page.locator('#notice').textContent(), 'Desk moved to 10.20.0.28:3389, with its new identity. Open sessions to it were closed.');
  assert.equal(await page.locator('#server-name-now').textContent(), 'Desk · 10.20.0.28:3389');
  assert.equal(await page.locator('#server-card .server-state').textContent(), 'Ready');
  assert.equal((await page.request.post(`${config.Origin}/__fixture/next-minute`, { headers: { 'X-Fixture-Control': config.Control } })).status(), 204);
  await page.goto(config.Origin + '/servers'); await row('Desk').waitFor(); await settled();

  stage = 'desktop: add without checking';
  await page.locator('#add-server').click(); await page.locator('#server-dialog').waitFor({ state: 'visible' });
  await page.locator('#server-kind [data-protocol=rdp]').click();
  await page.locator('#server-name').fill('Side'); await page.locator('#server-address').fill('10.20.0.10'); await page.locator('#server-submit').click();
  await page.locator('#server-paste').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#server-verify').isChecked(), 'the check was not chosen from the start');
  assert(await page.locator('#server-unchecked').isHidden(), 'the warning showed with the check chosen');
  await page.locator('#server-verify').uncheck();
  assert(await page.locator('#server-steps').isHidden() && await page.locator('#server-unchecked').isVisible(), 'unticking the check did not say what it risks');
  assert.equal(await page.locator('#server-submit').textContent(), 'Add without checking');
  await page.locator('#server-submit').click();
  await page.locator('#account-dialog').waitFor({ state: 'visible' }); await settled();
  await page.locator('#account-cancel').click(); await page.locator('#account-dialog').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#server-card .server-state').textContent(), 'Not checked');

  stage = 'desktop: check it later';
  await page.locator('#server-card').getByRole('button', { name: 'Check now', exact: true }).click(); await page.locator('#identity-paste').waitFor({ state: 'visible' }); await settled();
  assert(await page.locator('#identity-verify-choice').isHidden(), 'marking a server checked could skip the check');
  await page.locator('#identity-answer').fill(config.Side); await page.locator('#identity-submit').click();
  await page.locator('#identity-dialog').waitFor({ state: 'hidden' }); await settled();
  await page.locator('#notice').filter({ hasText: /^Side is checked now\.$/ }).waitFor();
  assert.equal(await page.locator('#server-card .server-state').textContent(), 'Ready');

  stage = 'desktop: its account';
  const sharedPassword = config.SharedPassword;
  page.on('response', listen);
  await page.goto(config.Origin + deskPath); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  await page.locator('#account-user').fill('kbtest'); await page.locator('#account-secret').fill(sharedPassword); await page.locator('#account-submit').click();
  await page.locator('#notice').filter({ hasText: /^kbtest on Desk is ready: the people you ticked can connect now\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#account-secret').inputValue(), '', 'the typed password stayed on the page');
  // A refused one is emptied too, though its sheet stays open.
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  await page.locator('#account-user').fill('KBTEST'); await page.locator('#account-secret').fill(sharedPassword); await page.locator('#account-submit').click();
  await sheetNotice('account-dialog').filter({ hasText: /already has an account with that name/ }).waitFor(); await settled();
  assert(await page.locator('#account-dialog').isVisible()); assert.equal(await page.locator('#account-secret').inputValue(), '', 'a refused password stayed in its field');
  // So is one under a name no desktop opens with, which says how to type it.
  assert.match(await page.locator('#account-user-hint').textContent(), /for example Administrator, or CORP\\ali for a domain’s account\./);
  await page.locator('#account-user').fill('kb/test'); await page.locator('#account-secret').fill(sharedPassword); await page.locator('#account-submit').click();
  await sheetNotice('account-dialog').filter({ hasText: /^No desktop opens under that name\. Type it as Windows does, for example ali, CORP\\ali or ali@corp\.example\. / }).waitFor(); await settled();
  assert.equal(await page.locator('#account-secret').inputValue(), '', 'a refused password stayed in its field');
  await page.locator('#account-cancel').click(); await page.locator('#account-dialog').waitFor({ state: 'hidden' });
  assert.equal(await card('kbtest').locator('.server-account-how').textContent(), 'Password kept by Keybash');
  assert.match(await card('kbtest').locator('.server-account-set').textContent(), /^Set by alice \(you\) on /);
  // Its password is changed on the account's own page.
  await card('kbtest').getByRole('link', { name: 'Edit', exact: true }).click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#account-view-card .signin-card').getByRole('button', { name: 'Change password', exact: true }).click(); await page.locator('#secret-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#secret-lead').textContent(), 'Change it on Desk first, then type the new one here. Keybash uses it from the next session on; open sessions stay.');
  await page.locator('#secret-new').fill(`${sharedPassword}-2`); await page.locator('#secret-form button[type=submit]').click();
  await page.locator('#notice').filter({ hasText: /^Keybash uses the new password for kbtest on Desk from the next session on\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#secret-new').inputValue(), '', 'the new password stayed on the page');

  stage = 'desktop: its card';
  // On the account, alice finds it on her own page. Its desktop starts with
  // the password set last, which the page never had.
  await page.locator('.rail-item[data-page=access]').click(); await page.waitForURL(config.Origin + '/'); await settled();
  const deskCard = page.locator('#access .server-card'); await deskCard.waitFor();
  assert.equal(await deskCard.count(), 1);
  assert.equal(await deskCard.locator('.server-kind').textContent(), 'Desktop (RDP) · Server');
  assert.equal(await deskCard.locator('.server-screen').textContent(), 'kbtest@Desk · desktop');
  const deskID = await deskCard.getAttribute('data-account');
  assert.equal(await deskCard.getByRole('link', { name: 'Connect', exact: true }).getAttribute('href'), `/remote/rdp/${deskID}`);
  const asked = async () => (await page.request.get(config.Origin + '/__fixture/desktop', { headers: { 'X-Fixture-Control': config.Control } })).json();
  assert.equal((await asked()).calls, 0, 'a desktop started before it was opened');
  const [desktop] = await Promise.all([page.waitForEvent('popup'), deskCard.getByRole('link', { name: 'Connect', exact: true }).click()]);
  desktop.on('pageerror', error => errors.push(error.name)); desktop.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) external.push('external request'); });
  await desktop.waitForFunction(() => document.title === 'Desk · Keybash');
  let started; for (let tries = 0; tries < 100 && !(started = await asked()).calls; tries++) await desktop.waitForTimeout(100);
  assert.deepEqual(started, { calls: 1, username: 'kbtest', password: true }, 'the desktop did not start with the account\'s password');
  assert.doesNotMatch(await desktop.content(), new RegExp(sharedPassword), 'the desktop page held the password');
  await desktop.close();

  stage = 'a person\'s own page';
  // Someone invited is given access from their own page: a server, then one
  // of its accounts. Taking them off asks first.
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await settled();
  await page.locator('#invite-person').click(); await page.locator('#invite-dialog').waitFor({ state: 'visible' });
  await page.locator('#invite-name').fill('bob'); await page.locator('#invite-form button[type=submit]').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  await page.locator('#close-code').click();
  const bobRow = page.locator('.person', { hasText: 'bob' }); assert.equal(await bobRow.locator('.server-access').textContent(), 'No servers yet');
  await bobRow.getByRole('link', { name: 'bob', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'bob'); await page.locator('#person-access .empty-state').waitFor();
  await page.locator('#give-access').click(); await page.locator('#give-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#give-title').textContent(), 'Give bob access');
  await page.locator('#give-server').selectOption({ label: 'Desk · Desktop (RDP)' });
  assert.deepEqual(await page.locator('#give-accounts .role-option strong').allTextContents(), ['kbtest']); assert(await page.locator('#give-accounts input').isChecked());
  await page.locator('#give-server').selectOption({ label: 'Side · Desktop (RDP)' });
  assert(await page.locator('#give-none').isVisible(), 'a server with no account offered one'); assert(await page.locator('#give-submit').isDisabled());
  await page.locator('#give-server').selectOption({ label: 'Desk · Desktop (RDP)' }); await page.locator('#give-submit').click();
  await page.locator('#notice').filter({ hasText: /^bob can connect to Desk now\.$/ }).waitFor(); await settled();
  const bobAccess = page.locator('#person-access .access-item'); assert.equal(await bobAccess.count(), 1);
  assert.equal(await bobAccess.locator('.record-meta').textContent(), 'as kbtest · password kept by Keybash');
  await bobAccess.getByRole('button', { name: 'Take off', exact: true }).click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Take them off this account?'); assert.equal(await page.locator('#delete-name').textContent(), 'bob as kbtest on Desk');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^Taken off: bob as kbtest on Desk\.$/ }).waitFor(); await settled();
  assert.equal(await bobAccess.count(), 0);

  stage = 'activity';
  // Everything above is in the record, newest first, as plain sentences.
  await page.locator('.rail-item[data-page=activity]').click(); await page.waitForURL(config.Origin + '/activity'); await page.locator('#activity-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('.activity-entry').first().waitFor();
  const sentences = await page.locator('.activity-sentence').allTextContents();
  assert.equal(sentences[0], 'alice took bob off kbtest on Desk', 'the newest entry is not the last change');
  assert(sentences.includes('alice added Build box (terminal at 10.20.0.7:22)'), 'the added server is not in the record');
  assert(sentences.includes('alice moved Build box from 10.20.0.7:22 to 10.20.0.17:22'), 'the move is not in the record');
  // What the gateway found by itself is told once, whatever it read after.
  assert.equal(sentences.filter(text => text === 'Desk shows a different certificate than the one accepted: nobody can connect to it until an administrator checks it').length, 1, 'the renewed certificate is not in the record once');
  // Added straight into a folder, the line says which; a desktop added
  // unchecked into one carries five details, the most of any kind, and reads.
  await page.route(config.Origin + '/api/activity', async route => {
    const response = await route.fetch(), data = await response.json();
    const added = data.entries.find(e => e.kind === 'server-added' && e.server_name === 'Build box'), seq = Math.max(...data.entries.map(e => e.seq));
    data.entries.unshift({ ...added, seq: seq + 2, detail: { ...added.detail, folder: 'Production' } },
      { ...added, seq: seq + 1, server_name: 'Desk', detail: { protocol: 'rdp', fingerprint: added.detail.fingerprint, address: '10.20.0.8:3389', unchecked: 'yes', folder: 'Finance' } });
    data.entries.unshift({ seq: seq + 3, time: added.time, kind: 'server-certificate-ended', server: added.server, server_name: 'Desk', detail: { until: String(added.time) } });
    data.entries = data.entries.slice(0, 50);
    await route.fulfill({ response, body: JSON.stringify(data) });
  });
  await page.reload(); await page.locator('.activity-entry, #notice:not(:empty)').first().waitFor(); await settled();
  assert.equal(await page.locator('#notice').textContent(), '', 'the page refused an entry with five details');
  const newest = await page.locator('.activity-sentence').allTextContents();
  assert.match(newest[0], /^The certificate of Desk ended on \d{1,2} \w+ \d{4}: nobody can connect to it until it has a new one$/);
  assert.deepEqual(newest.slice(1, 3), ['alice added Build box (terminal at 10.20.0.7:22) into the folder Production', 'alice added Desk (desktop at 10.20.0.8:3389) into the folder Finance, without checking it on its own screen']);
  await page.unroute(config.Origin + '/api/activity'); await page.reload(); await page.locator('.activity-entry').first().waitFor(); await settled();
  assert(sentences.some(text => /^alice signed in/.test(text)), 'the sign-in is not in the record');
  assert(await page.locator('#activity-broken').isHidden(), 'the record says it broke');
  assert.equal(await page.locator('.activity-day').first().textContent(), 'Today');
  // Filters narrow it; Show everything takes them away. What it shows is a
  // row of tabs (ADR 0019); the three wider ones offer their parts.
  const tab = name => page.locator('#activity-tabs').getByRole('tab', { name, exact: true });
  assert.deepEqual(await page.locator('#activity-tabs .activity-tab').allTextContents(), ['Everything', 'Sign-ins', 'Connections', 'Requests', 'People', 'Servers', 'Keybash']);
  assert.equal(await tab('Everything').getAttribute('aria-selected'), 'true'); assert(await page.locator('#activity-subtabs').isHidden(), 'Everything offers parts');
  await tab('People').click(); await settled();
  assert.equal(await tab('People').getAttribute('aria-selected'), 'true'); assert.equal(await tab('Everything').getAttribute('tabindex'), '-1', 'a tab not chosen is in the Tab order');
  for (const text of await page.locator('.activity-sentence').allTextContents()) assert.match(text, /invited|made|blocked|unblocked|reset|started|deleted|gave|who uses Keybash/, `the people filter showed: ${text}`);
  // No terminal was opened here, so there are no command lines, and the page says so.
  await tab('Connections').click(); await settled();
  assert.deepEqual(await page.locator('#activity-subtabs .activity-subtab').allTextContents(), ['All connections', 'Sessions', 'Command lines', 'Files']);
  assert.equal(await page.locator('#activity-subtabs [aria-pressed=true]').textContent(), 'All connections'); assert(await page.locator('#activity-clear').isVisible()); await checkBackdrop(page, 'room', 'the connections in Activity');
  await page.locator('#activity-subtabs').getByRole('button', { name: 'Command lines', exact: true }).click(); await settled();
  assert.equal(await page.locator('#activity-subtabs [aria-pressed=true]').textContent(), 'Command lines'); assert.equal(await tab('Connections').getAttribute('aria-selected'), 'true', 'a part left its tab');
  assert.equal(await page.locator('.activity-entry').count(), 0, 'the command lines filter showed entries no terminal wrote');
  assert.equal(await page.locator('#activity-empty').textContent(), 'Nothing matches these choices.');
  // The arrow keys move along the tabs, as in any row of tabs.
  await tab('Connections').focus(); await page.keyboard.press('ArrowRight'); await settled();
  assert.equal(await tab('Requests').getAttribute('aria-selected'), 'true'); assert.equal(await page.evaluate(() => document.activeElement?.textContent), 'Requests');
  assert(await page.locator('#activity-subtabs').isHidden(), 'Requests offers parts');
  await page.locator('#activity-clear').click(); await settled();
  assert(await page.locator('#activity-clear').isHidden());
  assert.equal(await tab('Everything').getAttribute('aria-selected'), 'true', 'Show everything left a tab chosen');
  // With one server chosen, the page says which, and no line repeats its
  // name: a line about the server itself says "this server".
  assert(await page.locator('#activity-scope').isHidden(), 'the one-server note shows for every server');
  // (Build box was removed above, so the desktop that is left is chosen.)
  await page.locator('#activity-server').selectOption({ label: 'Desk' }); await settled();
  assert(await page.locator('#activity-scope').isVisible(), 'the page does not say which server it shows');
  assert.equal(await page.locator('#activity-scope').textContent(), 'Only Desk: its name is left out of each line.');
  const one = await page.locator('.activity-sentence').allTextContents();
  assert.equal(one[0], 'alice took bob off kbtest', 'a line about an account still names the chosen server');
  assert.deepEqual(one.filter(text => /\bDesk\b/.test(text)), [], 'a line repeats the chosen server');
  assert(one.includes('This server shows a different certificate than the one accepted: nobody can connect to it until an administrator checks it'), `the renewed certificate does not say this server: ${one.join(' | ')}`);
  assert(one.some(text => text.startsWith('alice added this server (desktop at ')), `the server’s own line does not say this server: ${one.join(' | ')}`);
  await page.locator('#activity-clear').click(); await settled();
  assert(await page.locator('#activity-scope').isHidden(), 'the one-server note stayed for every server');
  assert.equal((await page.locator('.activity-sentence').allTextContents())[0], 'alice took bob off kbtest on Desk', 'the name did not come back');

  stage = 'accounts across servers';
  // ADR 0018. The Accounts page lists each account once, wherever it is. Its
  // own page puts it on more servers, a password only when typed again, and
  // a server's page shows it with where else it is.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await page.locator('#accounts-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'Accounts');
  const kbRow = page.locator('#account-list .account-row', { hasText: 'kbtest' });
  assert.equal(await page.locator('#account-list .account-row').count(), 1);
  assert.equal(await kbRow.locator('.record-meta').textContent(), 'Password kept by Keybash · Desk');
  await kbRow.getByRole('link', { name: 'Edit', exact: true }).click(); await page.waitForURL(/\/accounts\/[a-f0-9]{32}$/); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('h1').textContent(), 'kbtest'); assert.equal(await page.locator('#back-link').textContent(), 'Accounts');
  assert.equal(await page.locator('#lead').textContent(), 'Password kept by Keybash · on Desk');
  const places = page.locator('#account-places .place-row');
  assert.deepEqual(await places.locator('.record-name').allTextContents(), ['Desk']);
  assert.equal(await places.getByRole('button', { name: 'Take off', exact: true }).count(), 0, 'its only server offered Take off');
  await page.locator('#account-add-servers').click(); await page.locator('#place-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#place-title').textContent(), 'Put kbtest on more servers');
  const pick = name => page.locator('#place-servers .pick-server').filter({ has: page.locator('strong', { hasText: new RegExp(`^${name}$`) }) });
  assert(await pick('Desk').locator('input').isDisabled(), 'a server it is on could be ticked again');
  assert.equal(await pick('Desk').locator('.pick-text span').textContent(), 'On it already');
  assert(await page.locator('#place-proof-field').isVisible(), 'a password went on with nothing typed again');
  await pick('Side').locator('input').check();
  // A wrong password changes nothing, and leaves nothing in its field.
  await page.locator('#place-proof').fill('not the password'); await page.locator('#place-submit').click();
  await sheetNotice('place-dialog').filter({ hasText: /^That is not this account’s password, so nothing changed\. Keybash records each wrong try\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#place-proof').inputValue(), '', 'a wrong password stayed in its field');
  assert.deepEqual(await places.locator('.record-name').allTextContents(), ['Desk'], 'a wrong password put it on');
  await page.locator('#place-proof').fill(`${sharedPassword}-2`); await page.locator('#place-submit').click(); await page.locator('#place-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^kbtest is on Side now\. Everyone on it can connect there\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#place-proof').inputValue(), '', 'the typed password stayed on the page');
  assert.equal(await page.locator('#lead').textContent(), 'Password kept by Keybash · on 2 servers');
  assert.deepEqual(await places.locator('.record-name').allTextContents(), ['Desk', 'Side']);
  assert.equal(await places.getByRole('button', { name: 'Take off', exact: true }).count(), 2);
  // Each server's page shows it once, says where else it is, and takes it
  // off that server only, asking first.
  await places.filter({ hasText: 'Side' }).getByRole('link', { name: 'Side', exact: true }).click(); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await card('kbtest').locator('.server-account-how').textContent(), 'Password kept by Keybash · also on 1 other server');
  assert.deepEqual(await card('kbtest').locator('.server-account-actions button').allTextContents(), ['Take off']);
  await card('kbtest').getByRole('button', { name: 'Take off', exact: true }).click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Take this account off the server?'); assert.equal(await page.locator('#delete-name').textContent(), 'kbtest on Side');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^Taken off: kbtest on Side\.$/ }).waitFor(); await settled();
  assert.equal(await card('kbtest').count(), 0); await page.locator('#accounts .empty-state').waitFor();
  // The other door: on a server's page, an account you have goes on it.
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  assert(await page.locator('#account-door').isVisible(), 'a server offered no account you have');
  await page.locator('#account-door .segment[data-door=have]').click();
  assert(await page.locator('#account-new').isHidden() && await page.locator('#account-have').isVisible());
  assert.equal(await page.locator('#account-submit').textContent(), 'Put it on');
  assert.deepEqual(await page.locator('#account-choices .role-option strong').allTextContents(), ['kbtest']); assert(await page.locator('#account-choices input').isChecked());
  assert(await page.locator('#account-proof-field').isVisible(), 'a password went on with nothing typed again');
  await page.locator('#account-proof').fill(`${sharedPassword}-2`); await page.locator('#account-submit').click(); await page.locator('#account-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^kbtest is on Side now\. Everyone on it can connect there\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#account-proof').inputValue(), '', 'the typed password stayed on the page');
  assert.equal(await card('kbtest').locator('.server-account-how').textContent(), 'Password kept by Keybash · also on 1 other server');
  // A new account from the Accounts page goes on the servers ticked, and
  // its own page opens.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  await page.locator('#new-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#account-title').textContent(), 'New account'); assert(await page.locator('#account-door').isHidden());
  if (await page.locator('#account-kind').isVisible()) await page.locator('#account-kind [data-kind=password]').click();
  await page.locator('#account-user').fill('kbtest');
  const pickNew = name => page.locator('#account-servers .pick-server').filter({ has: page.locator('strong', { hasText: new RegExp(`^${name}$`) }) });
  assert.equal(await pickNew('Desk').locator('.pick-text span').textContent(), 'Has an account named kbtest');
  await page.locator('#account-user').fill('ops'); await page.locator('#account-secret').fill(sharedPassword);
  await page.locator('#account-submit').click(); await sheetNotice('account-dialog').filter({ hasText: /^Choose at least one server\.$/ }).waitFor();
  await page.locator('#account-secret').fill(sharedPassword);
  await pickNew('Desk').locator('input').check(); await pickNew('Side').locator('input').check();
  await page.locator('#account-submit').click(); await page.waitForURL(/\/accounts\/[a-f0-9]{32}$/); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#notice').filter({ hasText: /^ops on 2 servers is saved\. Choose who signs in with it\.$/ }).waitFor();
  assert.equal(await page.locator('h1').textContent(), 'ops'); assert.deepEqual(await places.locator('.record-name').allTextContents(), ['Desk', 'Side']);
  assert.equal(await page.locator('#account-secret').inputValue(), '', 'the typed password stayed on the page');
  // Removing the whole account asks first, and it leaves every server.
  await page.locator('#account-remove').click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Remove this account?'); assert.equal(await page.locator('#delete-name').textContent(), 'ops');
  await page.locator('#confirm-delete').click(); await page.waitForURL(config.Origin + '/accounts'); await page.locator('#notice').filter({ hasText: /^ops was removed\.$/ }).waitFor(); await settled();
  assert.deepEqual(await page.locator('#account-list .account-row-name').allTextContents(), ['kbtest']);
  // The list is checked whole: each account named by exactly the servers it
  // is on, and a key, or one waiting, on terminals alone. A list that does not fit is
  // refused, and no account shows.
  const shape = await (await page.request.get(config.Origin + '/api/servers', { headers: await withKey(page) })).json();
  const kb = shape.accounts.find(a => a.username === 'kbtest'), side = shape.servers.find(s => s.name === 'Side');
  assert.deepEqual(kb.servers.map(p => p.server).sort(), shape.servers.filter(s => s.accounts.includes(kb.id)).map(s => s.id).sort());
  const unnamed = structuredClone(shape); unnamed.servers.find(s => s.id === side.id).accounts = [];
  const strayed = structuredClone(shape); strayed.servers.find(s => s.id !== side.id && !s.accounts.includes(kb.id))?.accounts.push(kb.id);
  const keyed = structuredClone(shape); Object.assign(keyed.accounts.find(a => a.id === kb.id), { kind: 'ssh-key', line: `restrict,pty ssh-ed25519 ${'A'.repeat(68)} keybash`, fingerprint: `SHA256:${'A'.repeat(43)}` });
  const twice = structuredClone(shape); twice.accounts.push(structuredClone(twice.accounts[0]));
  // A key waiting to replace a password is for terminals alone too.
  const waitingKey = structuredClone(shape); Object.assign(waitingKey.accounts.find(a => a.id === kb.id), { next: `restrict,pty ssh-ed25519 ${'A'.repeat(68)} keybash`, next_fingerprint: `SHA256:${'B'.repeat(43)}` });
  for (const [what, bad] of [['an account its server does not name', unnamed], ['a server naming an account not on it', strayed], ['a key on a desktop', keyed], ['a key waiting on a desktop', waitingKey], ['an account listed twice', twice]]) {
    if (bad === strayed && !shape.servers.some(s => s.id !== side.id && !s.accounts.includes(kb.id))) continue;
    await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(bad) }));
    await page.goto(config.Origin + '/accounts'); await settled();
    await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await page.locator('#account-list .account-row').count(), 0, `the page showed a list with ${what}`);
    await page.unroute(config.Origin + '/api/servers');
  }
  // An account whose name no desktop opens with says so where it could go on
  // one, from its own page and from the server's.
  const slashed = structuredClone(shape), slash = slashed.accounts.find(a => a.id === kb.id);
  slash.windows = false; slash.servers = slash.servers.filter(p => p.server !== side.id);
  const bare = slashed.servers.find(s => s.id === side.id); bare.accounts = bare.accounts.filter(id => id !== kb.id);
  await page.route(config.Origin + '/api/servers', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(slashed) }));
  await page.goto(`${config.Origin}/accounts/${kb.id}`); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#account-add-servers').click(); await page.locator('#place-dialog').waitFor({ state: 'visible' });
  assert.equal(await pick('Side').locator('.pick-text span').textContent(), 'No desktop opens under its name');
  assert(await pick('Side').locator('input').isDisabled(), 'a desktop could be ticked for a name that opens none');
  await page.goto(`${config.Origin}/servers/${side.id}`); await page.locator('#server-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#add-account').click(); await page.locator('#account-dialog').waitFor({ state: 'visible' }); await page.locator('#account-door .segment[data-door=have]').click();
  assert.equal(await page.locator('#account-choices .role-option', { hasText: 'kbtest' }).locator('.role-text span').textContent(), 'Side: no desktop opens under its name');
  assert(await page.locator('#account-choices input').first().isDisabled());
  await page.unroute(config.Origin + '/api/servers');
  await page.goto(config.Origin + '/accounts'); await settled(); await page.locator('#account-list .account-row').first().waitFor();

  stage = 'access on request';
  // ADR 0019. An approver, invited as one, is put on kbtest needing approval;
  // asking gives nothing until an administrator approves it on Requests, and
  // the time ends when asked, or at End now, leaving her on it. A denial says why.
  assert.equal((await page.request.post(`${config.Origin}/__fixture/next-minute`, { headers: { 'X-Fixture-Control': config.Control } })).status(), 204);
  assert.equal(await page.locator('#role-dialog input[value=approver]').count(), 1, 'a role cannot be changed to Approver');
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await settled();
  await page.locator('#invite-person').click(); await page.locator('#invite-dialog').waitFor({ state: 'visible' });
  assert.deepEqual(await page.locator('#invite-dialog .role-option strong').allTextContents(), ['User', 'Approver', 'Auditor', 'Administrator']);
  await page.locator('#invite-name').fill('carol'); await page.locator('#invite-dialog input[value=approver]').check(); await page.locator('#invite-form button[type=submit]').click();
  await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  const carolCode = await page.locator('#person-code').textContent(); await page.locator('#close-code').click();
  assert.equal(await page.locator('.person', { hasText: 'carol' }).locator('.record-meta').textContent(), 'Approver');
  // A change of role is told as what it is, an approver's too.
  await page.locator('.person', { hasText: 'carol' }).getByRole('link', { name: 'carol', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  for (const [role, words] of [['user', 'carol is now a user, from their next sign-in.'], ['approver', 'carol is now an approver, from their next sign-in.']]) {
    await page.locator('#person-card').getByRole('button', { name: 'Change role', exact: true }).click(); await page.locator('#role-dialog').waitFor({ state: 'visible' });
    await page.locator(`#role-dialog input[value=${role}]`).check(); await page.locator('#role-submit').click();
    await page.locator('#notice').filter({ hasText: words }).waitFor(); await settled();
  }
  // Carol takes up her invitation in a browser of her own.
  const carolContext = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1000 } });
  const carol = await carolContext.newPage();
  carol.on('pageerror', error => errors.push(error.name));
  carol.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) external.push('external request'); });
  const carolSettled = () => carol.waitForFunction(() => !document.body.hasAttribute('data-busy'));
  const carolPassword = 'Synthetic approver password 2026!';
  await carol.goto(config.Origin + '/login'); await carol.locator('#show-claim').click(); await carol.locator('#claim').waitFor({ state: 'visible' });
  await carol.locator('#claim-user').fill('carol'); await carol.locator('#claim-code').fill(carolCode); await carol.locator('#claim-password').fill(carolPassword); await carol.locator('#claim-confirm').fill(carolPassword); await carol.locator('#claim button').click();
  await carol.waitForURL(config.Origin + '/'); await carol.locator('#enroll').waitFor({ state: 'visible' }); await carolSettled();
  await carol.locator('#begin-enroll').click(); await carol.locator('#seed-panel').waitFor({ state: 'visible' }); const carolSeed = await carol.locator('#seed').textContent(); await carolSettled();
  await carol.locator('#enrollment-code').fill(otp(carolSeed, Math.floor(Date.now() / 30000))); await carol.locator('#enrollment button').click(); await carol.locator('#recovery').waitFor({ state: 'visible' }); await carolSettled();
  await carol.locator('#saved-recovery').click(); await carol.locator('#vault').waitFor({ state: 'visible' }); await carolSettled();
  assert.equal(await carol.locator('h1').textContent(), 'Your servers');
  assert.deepEqual(await carol.locator('.rail-item:visible').evaluateAll(items => items.map(item => item.dataset.page)), ['access', 'files', 'requests', 'account']);
  await carol.locator('#access .empty-state').waitFor();

  // On Requests, alice starts a rule for kbtest (ADR 0019). Only people on
  // it are listed, so carol, not on it yet, is not; ticking someone who
  // connects directly asks first, and Cancel leaves them so.
  await page.locator('.rail-item[data-page=requests]').click(); await page.waitForURL(config.Origin + '/requests'); await page.locator('#requests-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#requests-empty .empty-title').textContent(), 'No rules yet');
  assert(await page.locator('#requests-rules-head').isHidden(), 'an empty page shows the rules heading');
  await page.locator('#requests-empty').getByRole('button', { name: 'New rule', exact: true }).click(); await page.locator('#rule-dialog').waitFor({ state: 'visible' });
  const preview = () => page.locator('#rule-preview .rule-sentence').textContent();
  assert.equal(await page.locator('#rule-title').textContent(), 'New rule');
  assert.equal(await preview(), 'Who? needs approval for which account?, for up to 4 hours each time, approved by any approver.');
  assert.equal(await page.locator('#rule-effect').textContent(), 'Choose an account, then who on it needs approval.');
  let ruleChanges = 0; const countRule = request => { if (/\/api\/accounts\/[0-9a-f]{32}\/(approval-(require|lift)|approver-(grant|revoke)|longest)$/.test(request.url())) ruleChanges++; };
  page.on('request', countRule);
  await page.locator('#rule-submit').click(); await page.locator('#rule-dialog .dialog-notice').filter({ hasText: /^Choose an account\.$/ }).waitFor();
  await page.locator('#rule-account').selectOption({ label: 'kbtest · Desk and Side' });
  assert.deepEqual(await page.locator('#rule-times .time-option span').allTextContents(), ['15 minutes', '1 hour', '4 hours', '8 hours', '1 day', '7 days']);
  assert(await page.locator('#rule-times input[value="14400"]').isChecked(), 'the longest time does not start at 4 hours');
  assert.deepEqual(await page.locator('#rule-approvers .role-option strong').allTextContents(), ['carol'], 'someone without the role could be named an approver');
  assert.equal(await page.locator('#rule-approvers-hint').textContent(), 'Tick none and any approver answers. Administrators always can.');
  assert.deepEqual(await page.locator('#rule-people .role-option strong').allTextContents(), ['alice (you)'], 'someone not on the account was offered');
  assert.equal(await page.locator('#rule-people .role-text span').textContent(), 'Connects directly now');
  assert.equal(await page.locator('#rule-people-hint').textContent(), 'Only people on this account are listed. To add someone, put them on it first, with Change who on its page.');
  await page.locator('#rule-submit').click(); await page.locator('#rule-dialog .dialog-notice').filter({ hasText: /^Tick at least one person who needs approval\.$/ }).waitFor();
  const aliceRule = page.locator('#rule-people .role-option input');
  await aliceRule.check(); await page.locator('#approval-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#approval-title').textContent(), 'Make alice (you) need approval?');
  assert.equal(await page.locator('#approval-hint').textContent(),
    'alice (you) connects to kbtest directly now. Saving stops that at once and ends their open sessions through it. From then on they ask for access, and connect only for the time an approver allows.');
  await page.locator('#approval-cancel').click(); await page.locator('#approval-dialog').waitFor({ state: 'hidden' });
  assert(!await aliceRule.isChecked(), 'Cancel left alice ticked');
  assert.equal(await preview(), 'Who? needs approval for kbtest on Desk and Side, for up to 4 hours each time, approved by any approver.');
  // An administrator needs approval as anyone does: no note says otherwise.
  await aliceRule.check(); await page.locator('#approval-dialog').waitFor({ state: 'visible' });
  await page.locator('#approval-confirm').click(); await page.locator('#approval-dialog').waitFor({ state: 'hidden' });
  assert(await aliceRule.isChecked(), 'Yes took alice off the rule');
  assert.equal(await page.locator('#rule-dialog .lift-note:visible').count(), 0, 'a note showed for an administrator who needs approval');
  await aliceRule.uncheck();
  assert.equal(await preview(), 'Who? needs approval for kbtest on Desk and Side, for up to 4 hours each time, approved by any approver.');
  await page.locator('#rule-cancel').click(); await page.locator('#rule-dialog').waitFor({ state: 'hidden' });
  assert.equal(ruleChanges, 0, 'half a rule was sent');
  // Carol is put on kbtest first, from its page. With no rule yet she
  // connects directly unless chosen otherwise, and does.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  await page.locator('#account-list .account-row', { hasText: 'kbtest' }).getByRole('link', { name: 'Edit', exact: true }).click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  const kbAccount = new URL(page.url()).pathname.split('/').pop();
  // With no rule, the foot of its People card says everyone connects
  // directly, and offers one (ADR 0019).
  const strip = page.locator('#account-who .rule-strip');
  assert.equal(await strip.getAttribute('data-rule'), 'off');
  assert.equal(await strip.locator('.rule-strip-text').textContent(), 'Everyone here connects directly. Require approval when someone should connect only for a time, approved each time.');
  assert.deepEqual(await page.locator('#account-view-panel .section-head h2').allTextContents(), ['Servers', 'People', 'Settings'], 'the account page’s headings');
  await page.locator('#account-change-who').click(); await page.locator('#people-dialog').waitFor({ state: 'visible' });
  const carolChoice = page.locator('#people-choices .role-option', { has: page.locator('strong', { hasText: /^carol$/ }) });
  assert(await carolChoice.locator('.mode-box').isHidden(), 'how carol connects was asked before she was ticked');
  await carolChoice.locator('input').check();
  assert.equal(await carolChoice.locator('.person-mode').inputValue(), 'no', 'an account with no rule chose Needs approval first');
  await page.locator('#people-submit').click(); await page.locator('#people-dialog').waitFor({ state: 'hidden' }); await settled();
  await carol.reload(); await carol.locator('#access .server-card').first().waitFor(); await carolSettled();
  assert.equal(await carol.locator('#access .server-card').getByRole('link', { name: 'Connect', exact: true }).count(), 2, 'carol, on kbtest, cannot connect');
  // The rule, from kbtest's own page: ticking carol asks first, Yes keeps
  // the tick, and saving stops her direct access at once.
  await strip.getByRole('button', { name: 'Require approval', exact: true }).click(); await page.locator('#rule-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#rule-title').textContent(), 'Make a rule for kbtest'); assert(await page.locator('#rule-account-field').isHidden(), 'the account’s own sheet asks which account');
  assert.deepEqual(await page.locator('#rule-people .role-option strong').allTextContents(), ['alice (you)', 'carol']);
  const carolRule = page.locator('#rule-people .role-option', { hasText: 'carol' }).locator('input');
  await carolRule.check(); await page.locator('#approval-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#approval-title').textContent(), 'Make carol need approval?'); assert.equal(await page.locator('#approval-confirm').textContent(), 'Yes, needs approval');
  await page.locator('#approval-confirm').click(); await page.locator('#approval-dialog').waitFor({ state: 'hidden' });
  assert(await carolRule.isChecked(), 'Yes took the tick back');
  await page.locator('#rule-times .time-option', { hasText: '1 day' }).click();
  assert.equal(await preview(), 'carol needs approval for kbtest on Desk and Side, for up to 1 day each time, approved by any approver.');
  assert.equal(await page.locator('#rule-effect').textContent(), 'carol sees Ask for access on its 2 cards in Your servers, and connects only for a time a request approved.');
  await page.locator('#rule-submit').click(); await page.locator('#rule-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^Saved the rule for kbtest\.$/ }).waitFor(); await settled();
  page.off('request', countRule); assert.equal(ruleChanges, 2, 'the rule was not sent as its two changes');
  // The rule joins the marks it explains: the strip says what Needs approval
  // means here, and its two settings and Delete rule are at hand.
  assert.equal(await strip.getAttribute('data-rule'), 'on');
  assert.equal(await strip.locator('.rule-strip-text').textContent(), 'Needs approval Those marked ask each time, for up to 1 day, approved by any approver.');
  assert.deepEqual(await strip.getByRole('button').allTextContents(), ['1 day', 'any approver', 'Delete rule'], 'an account with a rule offers to make one');
  assert.equal(await strip.locator('a').count(), 0, 'the account’s page links to itself');
  await strip.getByRole('button', { name: 'Change the longest request for kbtest', exact: true }).click(); await page.locator('#longest-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#longest-title').textContent(), 'Longest time for kbtest'); await page.locator('#longest-cancel').click();
  const carolChip = page.locator('#account-view-panel .person-chip', { hasText: 'carol' });
  assert.equal(await carolChip.locator('.chip-term').textContent(), 'needs approval');
  await carol.reload(); await carol.locator('#access .ask-card').first().waitFor(); await carolSettled();
  assert.equal(await carol.locator('#access .server-card').getByRole('link', { name: 'Connect', exact: true }).count(), 0, 'needing approval left carol connecting');
  // Requests shows the rule. Each word changes its part: the longest time,
  // who approves, and who needs approval, on the rule's own sheet.
  await page.locator('.rail-item[data-page=requests]').click(); await page.waitForURL(config.Origin + '/requests'); await page.locator('#requests-panel').waitFor({ state: 'visible' }); await settled();
  const rules = page.locator('#requests-rules .rule-row');
  assert.equal(await rules.count(), 1); assert(await page.locator('#requests-empty .empty-state').count() === 0, 'a page with a rule still says there is none');
  assert.equal(await rules.locator('.rule-sentence').textContent(), 'carol needs approval for kbtest on Desk and Side, for up to 1 day each time, approved by any approver.');
  assert.equal(await rules.locator('a.rule-word').getAttribute('href'), `/accounts/${kbAccount}`);
  await rules.getByRole('button', { name: 'Change the longest request for kbtest', exact: true }).click(); await page.locator('#longest-dialog').waitFor({ state: 'visible' });
  assert(await page.locator('#longest-choices input[value="86400"]').isChecked(), 'the longest time was not saved'); await page.locator('#longest-cancel').click();
  await rules.getByRole('button', { name: 'Change who approves requests for kbtest', exact: true }).click(); await page.locator('#lists-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#lists-title').textContent(), 'Who approves requests for kbtest?');
  assert.deepEqual(await page.locator('#lists-choices .role-option strong').allTextContents(), ['carol']); await page.locator('#lists-cancel').click();
  await rules.getByRole('button', { name: 'Change who needs approval for kbtest', exact: true }).click(); await page.locator('#rule-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#rule-title').textContent(), 'The rule for kbtest');
  assert.equal(await page.locator('#rule-people .role-option', { hasText: 'carol' }).locator('.role-text span').textContent(), 'Needs approval now');
  // Unticking her warns, by name, before anything is saved.
  assert(await page.locator('#rule-lift').isHidden(), 'the sheet warned before anyone was unticked');
  await carolRule.uncheck();
  assert.equal(await page.locator('#rule-lift').textContent(), 'carol will connect to kbtest without asking. To keep them out, take them off it instead.');
  await page.locator('#rule-cancel').click(); await page.locator('#rule-dialog').waitFor({ state: 'hidden' });
  // Accounts marks it.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  assert.equal(await page.locator('#account-list .account-row', { hasText: 'kbtest' }).locator('.request-tag').textContent(), 'Needs approval');

  // Carol sees kbtest on each of its servers, and asks.
  const askCards = carol.locator('#access .ask-card');
  await carol.reload(); await askCards.first().waitFor(); await carolSettled();
  assert.equal(await askCards.count(), 2, 'an account on two servers did not show on both');
  assert.deepEqual(await askCards.locator('.trust-state').allTextContents(), ['Needs approval', 'Needs approval']);
  assert.equal(await askCards.first().locator('.server-help').textContent(), 'Ask, and an approver can let you in for up to 1 day. It signs in on 2 servers, and approval opens all of them.');
  assert.equal(await askCards.getByRole('link').count(), 0, 'a card one may only ask for opens something');
  await askCards.first().getByRole('button', { name: 'Ask for access', exact: true }).click(); await carol.locator('#ask-dialog').waitFor({ state: 'visible' });
  assert.equal(await carol.locator('#ask-title').textContent(), 'Ask for kbtest');
  assert.match(await carol.locator('#ask-lead').textContent(), /^On (Desk|Side) and 1 more server\. An approver or an administrator answers it; a request nobody answers expires after 24 hours\.$/);
  assert.equal(await carol.locator('#ask-times legend').textContent(), 'How long you need it');
  assert.equal(await carol.locator('#ask-times-hint').textContent(), 'Your time starts when it is approved, not now. kbtest allows up to 1 day.');
  assert.deepEqual(await carol.locator('#ask-times .time-option span').allTextContents(), ['15 minutes', '1 hour', '4 hours', '8 hours', '1 day']);
  assert(await carol.locator('#ask-times input[value="3600"]').isChecked(), 'the sheet does not start at an hour');
  let asks = 0; carol.on('request', request => { if (request.url() === config.Origin + '/api/requests' && request.method() === 'POST') asks++; });
  // What draws nothing is not counted, and does not reach the server.
  await carol.locator('#ask-reason').fill('ok\u200b\u00ad\u200b'); await carol.locator('#ask-submit').click();
  await carol.locator('#ask-dialog .dialog-notice').filter({ hasText: /^Say why in 3 to 200 characters, on one line\.$/ }).waitFor();
  assert.equal(asks, 0, 'a reason the gateway refuses was sent');
  await carol.locator('#ask-times .time-option', { hasText: '8 hours' }).click();
  await carol.locator('#ask-reason').fill('  Check\u200b   the back\u00adup job '); await carol.locator('#ask-submit').click(); await carol.locator('#ask-dialog').waitFor({ state: 'hidden' });
  await carol.locator('#notice').filter({ hasText: /^Request sent: kbtest for 8 hours\. Connect shows on its card once it is approved\.$/ }).waitFor(); await carolSettled();
  assert.deepEqual(await askCards.locator('.trust-state').allTextContents(), ['Waiting', 'Waiting']);
  await askCards.first().getByRole('button', { name: 'Withdraw', exact: true }).click();
  await carol.locator('#notice').filter({ hasText: /^Withdrawn: your request for kbtest\.$/ }).waitFor(); await carolSettled();
  assert.deepEqual(await askCards.locator('.trust-state').allTextContents(), ['Needs approval', 'Needs approval']);
  await askCards.first().getByRole('button', { name: 'Ask for access', exact: true }).click(); await carol.locator('#ask-dialog').waitFor({ state: 'visible' });
  await carol.locator('#ask-times .time-option', { hasText: '8 hours' }).click(); await carol.locator('#ask-reason').fill('Check the backup job'); await carol.locator('#ask-submit').click();
  await carol.locator('#ask-dialog').waitFor({ state: 'hidden' }); await carolSettled();
  // Her own request is on her Requests page, for the others to answer.
  await carol.locator('.rail-item[data-page=requests]').click(); await carol.waitForURL(config.Origin + '/requests'); await carol.locator('#requests-panel').waitFor({ state: 'visible' }); await carolSettled();
  const own = carol.locator('#requests-waiting .request-row');
  assert.equal(await own.count(), 1); assert.equal(await own.locator('.record-name').textContent(), 'carol (you) asks for kbtest');
  assert.deepEqual(await own.locator('.record-actions button').allTextContents(), ['Withdraw'], 'her own request could be answered by her');
  assert.match(await own.locator('.request-after').textContent(), /^Yours: it goes to an administrator; no approver can answer it\. It expires [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}(?: \d{4})?, \d{2}:\d{2} if nobody answers\.$/, 'carol, the only approver, was told another could answer');
  assert(await carol.locator('#rail-requests').isHidden(), 'her own request is counted for her to answer');

  // Alice sees it waiting, and approves it.
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await settled();
  await page.locator('#rail-requests').filter({ hasText: /^1$/ }).waitFor();
  await page.locator('.rail-item[data-page=requests]').click(); await page.waitForURL(config.Origin + '/requests'); await page.locator('#requests-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#guide').getAttribute('href'), 'https://github.com/denyfirst/keybash/blob/main/docs/GUIDE.md#requests');
  // Only what is open shows: her withdrawn request has gone to Activity, and
  // the foot of the page says so, with the way there.
  const waiting = page.locator('#requests-waiting .request-row'), open = page.locator('#requests-panel .record:is(.request-row, .running-row)');
  assert.equal(await waiting.count(), 1); assert.equal(await open.count(), 1, 'the withdrawn request is still on Requests');
  assert.equal(await page.locator('#requests-waiting-count').textContent(), '1');
  assert.equal(await page.locator('#requests-history-text').textContent(), 'Answered and ended requests leave this page. Activity keeps each one for good: who asked, who answered, and why.');
  assert.equal(await page.locator('#requests-history-open').getAttribute('href'), '/activity');
  assert.deepEqual(await page.locator('#requests-panel .section-head:visible h2').allTextContents(), ['Waiting 1', 'Approval rules']);
  assert.equal(await waiting.locator('.record-name').textContent(), 'carol asks for kbtest');
  assert.match(await waiting.locator('.record-meta').textContent(), /^On Desk and Side · For 8 hours · asked [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}, \d{2}:\d{2}$/);
  assert.equal(await waiting.locator('.request-reason').textContent(), 'Check the backup job');
  assert.match(await waiting.locator('.request-after').textContent(), /^Goes to an administrator; no approver can answer it\. It expires /, 'the row does not say who answers');
  assert.equal(await waiting.locator('.pill').count(), 0, 'a waiting row says it waits, under Waiting');
  await waiting.getByRole('button', { name: 'Approve', exact: true }).click(); await page.locator('#answer-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#answer-title').textContent(), 'Approve carol’s request?');
  assert.equal(await page.locator('#answer-lead').textContent(), 'carol can connect as kbtest on Desk and Side for 8 hours, from now. Then their sessions through it end. They stay on it, and can ask again.');
  assert.equal(await page.locator('#answer-reason').textContent(), 'Check the backup job'); assert(await page.locator('#answer-note-field').isHidden(), 'approving asked for a reason');
  await page.locator('#answer-submit').click(); await page.locator('#answer-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^Approved: carol can connect as kbtest until / }).waitFor(); await settled();
  assert.equal(await waiting.count(), 0); assert(await page.locator('#rail-requests').isHidden());
  // Waiting keeps its place, and says nothing waits, without a count.
  assert.equal(await page.locator('#requests-waiting .requests-none').textContent(), 'Nothing waits for an answer now.'); assert(await page.locator('#requests-waiting-count').isHidden(), 'nothing waiting is counted');
  // It runs now: who, where, and a bar of the time left.
  const running = page.locator('#requests-running .running-row');
  assert.equal(await running.count(), 1); assert(await page.locator('#requests-running-head').isVisible());
  assert.equal(await running.locator('.record-name').textContent(), 'carol on kbtest');
  assert.equal(await running.locator('.record-meta').textContent(), 'On Desk and Side · Approved by alice · for 8 hours');
  assert.match(await running.locator('.running-left').textContent(), /^(8 h|7 h 5\d min) left · ends [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}(?: \d{4})?, \d{2}:\d{2}$/);
  const bar = await running.locator('progress').evaluate(p => ({ max: p.max, value: p.value, label: p.getAttribute('aria-label') }));
  assert(bar.max === 28800 && bar.value > 28700 && bar.label === 'Time left', `the bar: ${JSON.stringify(bar)}`);
  assert.equal(await open.count(), 1, 'running access is also listed as answered');
  assert.equal(await page.locator('#requests-running-head h2').textContent(), 'Active now');
  // Carol connects through it now, until the end shown.
  await carol.goto(config.Origin + '/'); await carol.locator('#access .server-card').first().waitFor(); await carolSettled();
  assert.equal(await askCards.count(), 0, 'the approved account still asks');
  assert.equal(await carol.locator('#access .server-card').getByRole('link', { name: 'Connect', exact: true }).count(), 2);
  assert.match(await carol.locator('#access .server-card .term-chip').first().textContent(), /^Until /);
  // On kbtest's page her chip says until when the approved time runs, and
  // her sheet how she connects (ADR 0019).
  stage = 'requests: an approved time';
  await page.goto(`${config.Origin}/accounts/${kbAccount}`); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.match(await carolChip.locator('.chip-term').textContent(), /^approved until \d{2}:\d{2}$/);
  await carolChip.click(); await page.locator('#term-dialog').waitFor({ state: 'visible' });
  assert.match(await page.locator('#term-approval-state').textContent(), /^Approved until /);
  assert.equal(await page.locator('#term-approval').textContent(), 'Let connect directly');
  assert(await page.locator('#term-clear').isHidden(), 'Remove end was offered with no end set');
  await page.locator('#term-cancel').click(); await page.locator('#term-dialog').waitFor({ state: 'hidden' });
  await page.goto(config.Origin + '/requests'); await running.first().waitFor(); await settled();
  // End now closes the time; carol stays on kbtest, and may ask again.
  await running.getByRole('button', { name: 'End now', exact: true }).click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'End this approved time now?'); assert.equal(await page.locator('#delete-name').textContent(), 'carol on kbtest');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^Ended: carol on kbtest\. They stay on the account and can ask again\.$/ }).waitFor(); await settled();
  assert.equal(await running.count(), 0); assert(await page.locator('#requests-running-head').isHidden());
  assert.equal(await open.count(), 0, 'ended access stays on Requests');
  assert.equal(await page.locator('#requests-waiting .requests-none').textContent(), 'Nothing waits for an answer now.');
  // Who signs in: carol stays on, needing approval. Bob, put on now, is
  // offered Needs approval first, since kbtest has a rule.
  await page.goto(`${config.Origin}/accounts/${kbAccount}`); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await carolChip.locator('.chip-term').textContent(), 'needs approval');
  await page.locator('#account-change-who').click(); await page.locator('#people-dialog').waitFor({ state: 'visible' });
  assert(await carolChoice.locator('input').isChecked(), 'carol came off kbtest when her time ended');
  assert.equal(await carolChoice.locator('.role-text > span:not(.mode-box)').textContent(), 'Approver · needs approval');
  const bobChoice = page.locator('#people-choices .role-option', { has: page.locator('strong', { hasText: /^bob$/ }) });
  await bobChoice.locator('input').check();
  assert.equal(await bobChoice.locator('.person-mode').inputValue(), 'yes', 'on an account with a rule, Needs approval was not chosen first');
  await page.locator('#people-submit').click(); await page.locator('#people-dialog').waitFor({ state: 'hidden' }); await settled();
  const bobChip = page.locator('#account-view-panel .person-chip', { hasText: 'bob' });
  assert.equal(await bobChip.locator('.chip-term').textContent(), 'needs approval');
  assert.equal(await strip.locator('.rule-strip-text').textContent(), 'Needs approval Those marked ask each time, for up to 1 day, approved by any approver.');
  // Bob's sheet lets him connect directly. Needing approval again asks
  // first, and Cancel leaves him as he is. Then he comes off kbtest.
  await bobChip.click(); await page.locator('#term-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#term-approval-state').textContent(), 'Needs approval');
  await page.locator('#term-approval').click(); await page.locator('#term-dialog .dialog-notice').filter({ hasText: /^bob connects to kbtest directly now\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#term-approval-state').textContent(), 'Connects directly'); assert.equal(await page.locator('#term-approval').textContent(), 'Require approval');
  await page.locator('#term-approval').click(); await page.locator('#approval-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#approval-confirm').textContent(), 'Require approval');
  assert.equal(await page.locator('#approval-hint').textContent(), 'bob connects to kbtest directly now. This stops that at once and ends their open sessions through it. From then on they ask for access, and connect only for the time an approver allows.', 'bob was called an administrator');
  await page.locator('#approval-cancel').click(); await page.locator('#approval-dialog').waitFor({ state: 'hidden' }); await settled();
  assert.equal(await page.locator('#term-approval-state').textContent(), 'Connects directly');
  await page.locator('#term-approval').click(); await page.locator('#approval-dialog').waitFor({ state: 'visible' });
  await page.locator('#approval-confirm').click();
  await page.locator('#term-dialog .dialog-notice').filter({ hasText: /^bob needs approval for kbtest now\. Their sessions through it ended\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#term-approval-state').textContent(), 'Needs approval');
  await page.locator('#term-cancel').click(); await page.locator('#term-dialog').waitFor({ state: 'hidden' });
  await page.locator('#account-change-who').click(); await page.locator('#people-dialog').waitFor({ state: 'visible' });
  await bobChoice.locator('input').uncheck(); await page.locator('#people-submit').click(); await page.locator('#people-dialog').waitFor({ state: 'hidden' }); await settled();
  assert.equal(await bobChip.count(), 0, 'bob is still on kbtest'); assert.equal(await strip.getAttribute('data-rule'), 'on');
  await page.goto(config.Origin + '/requests'); await page.locator('#requests-panel').waitFor({ state: 'visible' }); await settled();
  // Carol asks again; alice denies it, with a reason carol is shown.
  await carol.reload(); await askCards.first().waitFor(); await carolSettled();
  await askCards.first().getByRole('button', { name: 'Ask for access', exact: true }).click(); await carol.locator('#ask-dialog').waitFor({ state: 'visible' });
  await carol.locator('#ask-times .time-option', { hasText: '15 minutes' }).click(); await carol.locator('#ask-reason').fill('Read one log line'); await carol.locator('#ask-submit').click();
  await carol.locator('#ask-dialog').waitFor({ state: 'hidden' }); await carolSettled();
  await page.reload(); await waiting.first().waitFor(); await settled();
  await waiting.getByRole('button', { name: 'Deny', exact: true }).click(); await page.locator('#answer-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#answer-title').textContent(), 'Deny carol’s request?'); assert(await page.locator('#answer-note-field').isVisible(), 'denying offers no reason');
  assert.equal(await page.locator('#answer-submit').textContent(), 'Deny');
  await page.locator('#answer-note').fill('Use the staging box'); await page.locator('#answer-submit').click(); await page.locator('#answer-dialog').waitFor({ state: 'hidden' });
  await page.locator('#notice').filter({ hasText: /^Denied: carol’s request for kbtest\.$/ }).waitFor(); await settled();
  assert.equal(await open.count(), 0, 'a denied request stays on Requests');
  await carol.reload(); await askCards.first().waitFor(); await carolSettled();
  assert.equal(await askCards.first().locator('.ask-denied').textContent(), 'Your last request was not approved: Use the staging box');
  assert.equal(await askCards.first().getByRole('button', { name: 'Ask for access', exact: true }).count(), 1, 'a denial stopped asking again');
  // A card is checked whole: what it may ask for, and nothing it opens.
  const base = { account: 'a'.repeat(32), server: 'b'.repeat(32), name: 'Elsewhere', protocol: 'ssh', username: 'deploy', trust: 'verified', ask: 'ask', longest: 3600, reaches: 1 };
  const answerAsk = rows => carol.route(config.Origin + '/api/access', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(rows) }));
  await answerAsk([{ ...base, alone: true }]); await carol.reload(); await askCards.first().waitFor(); await carolSettled();
  assert.equal(await askCards.getByRole('button').count(), 0, 'a card nobody else could approve offered to ask');
  assert.match(await askCards.locator('.server-help').textContent(), /nobody else could approve a request for it/);
  await carol.unroute(config.Origin + '/api/access');
  for (const bad of [{ ...base, longest: 7200 }, { ...base, ask: 'waiting' }, { ...base, ask: 'maybe' }, { ...base, until: 2e9 }, { ...base, files: 'both' }, { ...base, denied: 'no' },
    { ...base, ask: 'waiting', request: 'c'.repeat(32), denied: 'Not now' }, { ...base, reaches: 0 }, { ...base, ask: 'waiting', request: 'c'.repeat(32), alone: true }, { ...base, ask: undefined }]) {
    await answerAsk([bad]); await carol.reload(); await carolSettled();
    await carol.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await carol.locator('#access .server-card').count(), 0, `the page showed a card it should refuse: ${JSON.stringify(bad)}`);
    await carol.unroute(config.Origin + '/api/access');
  }
  // Activity says each step, in words: the foot of Requests opens it on its
  // Requests tab.
  await page.reload(); await page.locator('#requests-panel').waitFor({ state: 'visible' }); await settled();
  await page.locator('#requests-history-open').click(); await page.waitForURL(config.Origin + '/activity'); await settled(); await page.locator('.activity-entry').first().waitFor();
  assert.equal(await page.locator('#activity-tabs [aria-selected=true]').textContent(), 'Requests'); assert(await page.locator('#activity-subtabs').isHidden(), 'Requests offers parts');
  const requestWords = (await page.locator('.activity-sentence').allTextContents()).join('\n');
  for (const line of [/^alice made carol need approval for kbtest \(on 2 servers\)$/m, /^alice set the longest request for kbtest \(on 2 servers\) to 1 day$/m,
    /^carol asked for kbtest \(on 2 servers\) for 8 hours: “Check the backup job”$/m, /^carol withdrew their request for kbtest \(on 2 servers\)$/m,
    /^alice approved carol’s request for kbtest \(on 2 servers\), until .+$/m, /^alice ended carol’s approved time on kbtest \(on 2 servers\) early$/m,
    /^alice put bob on kbtest \(on 2 servers\), needing approval$/m, /^alice let bob connect directly to kbtest \(on 2 servers\)$/m,
    /^alice made bob need approval for kbtest \(on 2 servers\)$/m, /^alice denied carol’s request for kbtest \(on 2 servers\): “Use the staging box”$/m]) assert.match(requestWords, line);
  assert.equal(await page.locator('.activity-entry[data-group=requests]').count(), await page.locator('.activity-entry').count(), 'Requests shows other kinds');
  await page.locator('.rail-item[data-page=requests]').click(); await page.waitForURL(config.Origin + '/requests'); await settled();
  // A request is checked whole: only waiting and running ones come, running
  // only once approved, and End only while running. One the page shows
  // first, so the refusals below are not of a shape it never draws.
  const shown = await page.evaluate(async headers => (await fetch('/api/requests', { headers })).json(), await withKey(page));
  assert.deepEqual(shown.requests, [], 'settled requests are still sent to the page');
  const nowSec = Math.floor(Date.now() / 1000);
  const good = { id: 'c'.repeat(32), account: kbAccount, username: 'kbtest', servers: [{ name: 'Desk', protocol: 'rdp' }], reaches: 2, person: 'd'.repeat(32), person_name: 'carol',
    seconds: 3600, reason: 'Check the backup job', asked: nowSec - 60, state: 'approved', answered: nowSec - 30, until: nowSec + 3600, by_name: 'alice', running: true, end: true };
  await page.route(config.Origin + '/api/requests', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ ...shown, requests: [good] }) }));
  await page.reload(); await page.locator('#requests-running .running-row').waitFor(); await settled();
  await page.unroute(config.Origin + '/api/requests');
  const waits = { ...good, state: 'waiting', expires: nowSec + 3600, answered: undefined, until: undefined, running: undefined, end: undefined, by_name: undefined };
  for (const bad of [{ ...good, state: 'ended' }, { ...good, state: 'denied', running: undefined, end: undefined }, { ...good, running: undefined, end: undefined },
    { ...good, state: 'waiting', expires: nowSec + 3600 }, { ...good, running: 'yes' }, { ...waits, expires: undefined }, { ...waits, end: true }, { ...good, until: good.answered }]) {
    await page.route(config.Origin + '/api/requests', route => route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify({ ...shown, requests: [bad] }) }));
    await page.reload(); await settled(); await page.locator('#notice').filter({ hasText: /./ }).waitFor();
    assert.equal(await page.locator('#requests-panel .record:is(.request-row, .running-row)').count(), 0, `the page showed a request it should refuse: ${JSON.stringify(bad)}`);
    await page.unroute(config.Origin + '/api/requests');
  }
  // Delete rule: everyone on it connects directly, so its sheet names them
  // first. Carol stays on kbtest, and her cards connect again.
  await page.reload(); await page.locator('#requests-rules .rule-row').waitFor(); await settled();
  await page.locator('#requests-rules .rule-row').getByRole('button', { name: 'Delete rule', exact: true }).click(); await page.locator('#delete-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#delete-title').textContent(), 'Delete this rule?'); assert.equal(await page.locator('#delete-name').textContent(), 'kbtest');
  assert.equal(await page.locator('#delete-lift').textContent(), 'carol will connect to kbtest directly, without asking. To keep them out, take them off it instead.');
  assert.equal(await page.locator('#delete-hint').textContent(), 'They stay on the account. Requests waiting for it can no longer be approved, and an approved time running now ends.');
  assert.equal(await page.locator('#confirm-delete').textContent(), 'Delete rule');
  await page.locator('#confirm-delete').click(); await page.locator('#notice').filter({ hasText: /^Deleted the rule for kbtest: everyone on it connects directly\.$/ }).waitFor(); await settled();
  assert.equal(await page.locator('#requests-rules .rule-row').count(), 0);
  // Nothing open and no rule: the page offers the first rule.
  assert.equal(await page.locator('#requests-empty .empty-title').textContent(), 'No rules yet');
  assert(await page.locator('#requests-empty').getByRole('button', { name: 'New rule', exact: true }).isVisible(), 'no rule left offers no new one');
  assert(await page.locator('#requests-history').isHidden(), 'an empty page points at what is not there');
  await carol.reload(); await carol.locator('#access .server-card').first().waitFor(); await carolSettled();
  assert.equal(await askCards.count(), 0, 'a card still asks after the rule was deleted');
  assert.equal(await carol.locator('#access .server-card').getByRole('link', { name: 'Connect', exact: true }).count(), 2, 'carol, still on kbtest, cannot connect');
  // Its own page says everyone connects directly, and offers a rule.
  await page.locator('.rail-item[data-page=accounts]').click(); await page.waitForURL(config.Origin + '/accounts'); await settled();
  assert.equal(await page.locator('#account-list .account-row', { hasText: 'kbtest' }).locator('.request-tag').count(), 0, 'Accounts still marks it Needs approval');
  await page.locator('#account-list .account-row', { hasText: 'kbtest' }).getByRole('link', { name: 'Edit', exact: true }).click(); await page.locator('#account-view-panel').waitFor({ state: 'visible' }); await settled();
  assert.equal(await strip.getAttribute('data-rule'), 'off');
  assert.equal(await strip.locator('.rule-strip-text').textContent(), 'Everyone here connects directly. Require approval when someone should connect only for a time, approved each time.');
  await strip.getByRole('button', { name: 'Require approval', exact: true }).click(); await page.locator('#rule-dialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#rule-title').textContent(), 'Make a rule for kbtest');
  assert.equal(await preview(), 'Who? needs approval for kbtest on Desk and Side, for up to 1 day each time, approved by any approver.');
  await page.locator('#rule-cancel').click();
  await carolContext.close();

  stage = 'starting over';
  // Someone who lost both comes back with nothing, and what they had is shown
  // beside the code, once.
  await page.locator('.rail-item[data-page=users]').click(); await page.waitForURL(config.Origin + '/users'); await settled();
  await page.locator('.person', { hasText: 'carol' }).getByRole('link', { name: 'carol', exact: true }).click(); await page.locator('#person-panel').waitFor({ state: 'visible' }); await settled();
  if (!await page.locator('#person-access .access-item').count()) {
    await page.locator('#give-access').click(); await page.locator('#give-dialog').waitFor({ state: 'visible' });
    await page.locator('#give-server').selectOption({ label: 'Desk · Desktop (RDP)' }); await page.locator('#give-submit').click();
    await page.locator('#give-dialog').waitFor({ state: 'hidden' }); await settled();
  }
  assert.equal(await page.locator('#person-access .access-item').count(), 1);
  await page.locator('#person-card').getByRole('button', { name: 'Reset access…', exact: true }).click(); await page.locator('#reset-dialog').waitFor({ state: 'visible' });
  await page.locator('#reset-dialog input[value=restart]').check(); assert.equal(await page.locator('#reset-submit').textContent(), 'Start over');
  assert.match(await page.locator('#reset-dialog .role-option', { hasText: 'start over' }).textContent(), /They come back as a user on no server/);
  await page.locator('#reset-submit').click(); await page.locator('#code-dialog').waitFor({ state: 'visible' }); await settled();
  assert.equal(await page.locator('#code-title').textContent(), 'New invite for carol');
  assert.match(await page.locator('#code-steps').textContent(), /They come back as a user on no server\. Give them what they need once they have signed in\. They had: Approver; 2 servers as kbtest\.$/);
  await page.locator('#close-code').click(); await page.locator('#notice').filter({ hasText: /^carol starts over with a new invite, as a user on no server\.$/ }).waitFor();
  assert.equal(await page.locator('#lead').textContent(), 'User · Invited'); assert.equal(await page.locator('#person-access .access-item').count(), 0);

  stage = 'a short window';
  // An administrator's menu on a short window: Sign out stays in view, the
  // pages scroll and keep the current one shown, and the folded menu still
  // names a page beside it.
  await page.setViewportSize({ width: 1280, height: 520 }); await page.waitForTimeout(200);
  const short = await page.evaluate(() => { const nav = document.querySelector('.rail-nav'), out = document.getElementById('logout').getBoundingClientRect();
    return { scrolls: nav.scrollHeight > nav.clientHeight, logout: out.top >= 0 && out.bottom <= innerHeight }; });
  assert(short.scrolls && short.logout, `the short menu: ${JSON.stringify(short)}`);
  await page.locator('.rail-item[data-page=account]').click(); await page.waitForURL(config.Origin + '/account'); await settled();
  const inView = () => page.locator('.rail-item[data-page=account]').evaluate(item => { const box = item.getBoundingClientRect(), nav = item.closest('.rail-nav').getBoundingClientRect(); return box.top >= nav.top - 1 && box.bottom <= nav.bottom + 1; });
  await page.locator('.rail-nav').evaluate(nav => { nav.scrollTop = 0; }); await page.reload(); await settled();
  assert(await inView(), 'the current page is out of sight in the menu');
  const folded = page.waitForResponse(response => response.url() === config.Origin + '/api/preferences' && response.request().method() === 'POST');
  await page.locator('#rail-collapse').click(); assert.equal((await folded).status(), 204);
  // The menu narrows over a quarter of a second; measure once it has.
  await page.waitForFunction(() => document.body.getAnimations().length === 0);
  await page.locator('.rail-item[data-page=account]').hover();
  const peek = await page.locator('.rail-item[data-page=account] .rail-label').evaluate(async label => { await Promise.all(label.getAnimations().map(a => a.finished)); const box = label.getBoundingClientRect(), hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    const item = label.closest('.rail-item').getBoundingClientRect(); return { width: Math.round(box.width), beside: box.left >= item.right, level: Math.abs((box.top + box.bottom) / 2 - (item.top + item.bottom) / 2) < 2, hit: label.contains(hit) }; });
  assert(peek.width > 40 && peek.beside && peek.level && peek.hit, `the folded menu's name: ${JSON.stringify(peek)}`);
  const opened = page.waitForResponse(response => response.url() === config.Origin + '/api/preferences' && response.request().method() === 'POST');
  await page.locator('#rail-collapse').click(); assert.equal((await opened).status(), 204);
  await page.setViewportSize({ width: 1280, height: 1000 });
  page.off('response', listen);
  // Nothing the page holds, or any answer it got, carries a secret.
  assert.doesNotMatch(await page.content(), new RegExp(sharedPassword));
  assert(answers.length >= 10, 'the answers were not searched');
  for (const answer of await Promise.all(answers)) assert(!answer.includes(sharedPassword) && !answer.includes('b3BlbnNzaC1rZXktdjE') && !answer.includes('PRIVATE KEY'), 'an answer carried a secret');

  assert.deepEqual(errors, []); assert.deepEqual(external, []);
  console.log('Servers page browser: list, refusals, compare-before-add, the first account, putting and replacing a key, This server, narrow pages, your servers and their card states, a terminal and a desktop through accounts, removal, renewal, unchecked desktop, giving access from a person\'s page, accounts across servers, changing an account\'s kind, access on request, two administrators, and a short window passed');
} catch (error) {
  console.log('Servers browser stage:', stage, error.code === 'ERR_ASSERTION' ? error.message : error.name);
  if (process.env.KEYBASH_SERVERS_SCREENSHOT) await page.screenshot({ path: process.env.KEYBASH_SERVERS_SCREENSHOT });
  throw new Error('servers page browser checks failed');
} finally { await context.close(); await browser.close(); }
