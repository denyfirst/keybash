// Test-only launcher: a disposable browser context, synthetic credentials and
// loopback TLS. This file is not included in the embedded runtime asset list.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import { withKey } from './page-key-check.mjs';
import {readFileSync} from 'node:fs';
import {createHmac} from 'node:crypto';

const config = JSON.parse(readFileSync(0, 'utf8'));
const origin = new URL(config.Origin);
assert.equal(origin.protocol, 'https:');
assert.equal(origin.hostname, '127.0.0.1');
assert.equal(origin.pathname, '/');
assert.equal(origin.search + origin.hash + origin.username + origin.password, '');
// WebGL off: these steps read the text the page draws, the GPU renderer's
// fallback; terminal-gpu-browser-test.mjs covers the GPU itself.
const browser = await chromium.launch({headless:!config.Interactive,args:['--disable-3d-apis'],...(process.env.KEYBASH_BROWSER_CHANNEL ? {channel: process.env.KEYBASH_BROWSER_CHANNEL} : {})});
const context = await browser.newContext({ignoreHTTPSErrors: true, acceptDownloads: false, serviceWorkers: 'block', viewport: {width: 1440, height: 1000}});
// Self-signed acceptance is confined to this disposable test context. Block
// external page/worker traffic; never change OS trust or normal browser flags.
await context.route('**/*', route => route.request().url().startsWith(config.Origin + '/') ? route.continue() : route.abort());
const errors = [];
context.on('page', page => page.on('pageerror', error => errors.push(error.name)));
const account = await context.newPage();
let stage = 'bootstrap';
let timer;
function otp(seed, counter) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...seed].map(ch => alphabet.indexOf(ch).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(byte => parseInt(byte, 2)));
  const raw = Buffer.alloc(8); raw.writeBigUInt64BE(BigInt(counter));
  const hash = createHmac('sha1', key).update(raw).digest();
  return ((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function settle() { await account.waitForFunction(() => !document.getElementById('logout')?.disabled); }
try {
  await account.goto(config.Origin + '/login');
  await account.locator('#setup-code').fill(config.Code);
  await account.locator('#setup-user').fill('demo');
  await account.locator('#setup-password').fill(config.Password);
  await account.locator('#bootstrap button').click();
  await account.waitForURL(config.Origin + '/'); await settle();
  assert.equal((await account.request.get(config.Origin + '/api/access', { headers: await withKey(account) })).status(), 403);
  stage = 'MFA';
  await account.locator('#begin-enroll').click();
  await account.locator('#seed-panel').waitFor({state: 'visible'});
  const seed = await account.locator('#seed').textContent(); await settle();
  const counter = Math.floor(Date.now() / 30000);
  await account.locator('#enrollment-code').fill(otp(seed, counter));
  await account.locator('#enrollment button').click();
  await account.locator('#recovery').waitFor({state: 'visible'}); await settle();
  const recovery = (await account.locator('#recovery-codes').inputValue()).split('\n');
  await account.locator('#saved-recovery').click(); await account.locator('#choose .choose-option', { hasText: 'A team' }).click(); await account.locator('#choose-done').click(); await account.locator('#vault').waitFor({state: 'visible'}); await settle();
  // The demo's one server gets an account with the demo person on it, as
  // the Servers page does (ADR 0010); signing in has just proved both factors.
  stage = 'sample account';
  const state = await (await account.request.get(config.Origin + '/api/session', { headers: await withKey(account) })).json();
  const headers = await withKey(account, {Origin: config.Origin, 'X-Keybash-CSRF': state.csrf});
  const self = (await (await account.request.get(config.Origin + '/api/users', { headers: await withKey(account) })).json()).self;
  const made = await account.request.post(config.Origin + '/api/servers/' + config.SSH + '/accounts', {headers, data: {kind: 'password', username: 'synthetic-user', secret: config.SSHSecret, people: self}});
  assert.equal(made.status(), 200);
  const connections = {ssh: (await made.json()).id};
  await account.reload(); await account.locator('#access-panel').waitFor({state: 'visible'}); await settle();
  const screenshot = process.env.KEYBASH_DEMO_SCREENSHOT;
  if (screenshot && !config.Interactive) await account.screenshot({path: screenshot + '-workspace.png', fullPage: true});

  {
    stage = 'interactive guide';
    const guide = await context.newPage();
    // about:blank is a separate disposable guide, never a product route or
    // script injected into the application. Only synthetic demo factors here.
    await guide.setContent(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Keybash · Demo guide</title><style>
      body{background:#111216;color:#e8eaf0;font:17px system-ui;max-width:820px;margin:52px auto;padding:0 24px;line-height:1.6}h1{font-size:38px}strong{color:#22d3ee}code,output{background:#20232b;padding:8px 12px;border-radius:6px;display:inline-block}output{font-size:28px;letter-spacing:5px}button{background:#0e7490;color:white;border:0;border-radius:6px;padding:12px 20px;font:inherit;cursor:pointer}textarea{width:100%;height:90px;background:#20232b;color:#eee;border:1px solid #444}small{color:#b3bac8}li{margin:10px 0}</style>
      <h1>keybash<span style="color:#22d3ee">.</span> Demo</h1>
      <p><strong>This is a local UI simulation.</strong> There is no real Linux shell, and no desktop: the desktop page needs a real Windows server. Do not enter your own server keys or passwords.</p>
      <button id="workspace">Open the workspace</button>
      <ol><li>Your servers has a sample terminal. Choose <b>Connect</b>.</li><li>In the terminal try <code>help</code>, <code>whoami</code>, <code>echo hello friend</code>, Ctrl+C and the paste preview.</li><li>Connecting needs no code; changing servers, their accounts and people asks for the code on your phone (not within 10 minutes of signing in). Signing out closes every open session.</li></ol>
      <p>Demo user: <code>demo</code><br>Demo password: <code id="password"></code></p>
      <p>Current MFA code: <output id="otp"></output><br><small id="remaining"></small><br><small>Each code works once. If the code was used at start-up, wait for the next 30-second code.</small></p>
      <details><summary>Demo MFA seed and one-time recovery codes</summary><p>To add it to an authenticator by hand: <code id="seed"></code></p><textarea id="recovery" readonly></textarea><p>Each recovery code works once. They exist only for this temporary demo.</p></details>
      <details><summary>Demo server identities</summary><p>Nobody types an identity to connect; Keybash takes it from the server list. These are for information only:</p><p>SSH: <code id="ssh-fingerprint"></code></p></details><p><small>The session ends when you close every demo window, or after an hour. Each start begins with new, temporary data.</small></p></html>`);
    await guide.locator('#ssh-fingerprint').evaluate((el, value) => { el.textContent = value; }, config.SSHFingerprint);
    await guide.locator('#password').evaluate((el, value) => { el.textContent = value; }, config.Password);
    await guide.locator('#seed').evaluate((el, value) => { el.textContent = value; }, seed);
    await guide.locator('#recovery').evaluate((el, value) => { el.value = value; }, recovery.join('\n'));
    await guide.exposeFunction('openWorkspace', async () => {
      if (!account.isClosed()) await account.bringToFront();
      else await (await context.newPage()).goto(config.Origin + '/');
    });
    await guide.locator('#workspace').evaluate(el => el.addEventListener('click', () => { void window.openWorkspace(); }));
    const update = async () => {
      if (guide.isClosed()) return;
      const now = Math.floor(Date.now() / 1000);
      await guide.evaluate(({code, seconds}) => {
        document.getElementById('otp').textContent = code;
        document.getElementById('remaining').textContent = `Next code in ${seconds} seconds.`;
      }, {code: otp(seed, Math.floor(now / 30)), seconds: 30 - now % 30});
    };
    await update();
    timer = setInterval(() => { void update().catch(() => {}); }, 1000);
    await guide.bringToFront();
    if (config.Interactive) {
      console.log('The Keybash demo is ready. A guide and the workspace opened in a separate browser window. The demo runs for at most one hour.');
      await new Promise(resolve => {
        browser.on('disconnected', resolve);
        const check = () => { if (context.pages().length === 0) resolve(); };
        for (const page of context.pages()) page.on('close', check);
        context.on('page', page => page.on('close', check));
      });
    } else {
      assert.match(await guide.locator('#otp').textContent(), /^[0-9]{6}$/);
      assert.equal((await guide.locator('#recovery').inputValue()).split('\n').length, 10); // no step-up spends one any more
      await guide.locator('#workspace').click();
      await account.waitForFunction(() => document.visibilityState === 'visible');
      await guide.close();
    }
  }
  if (!config.Interactive) {
    stage = 'SSH simulation';
    const terminal = await context.newPage();
    await terminal.goto(config.Origin + '/remote/ssh/' + connections.ssh);
    await terminal.locator('#status').filter({hasText: /^Connected$/}).waitFor();
    await terminal.locator('.xterm-helper-textarea').focus();
    await terminal.keyboard.type('echo Salam dostum'); await terminal.keyboard.press('Enter');
    await terminal.waitForFunction(() => (document.querySelector('.xterm-rows')?.textContent.match(/Salam dostum/g) ?? []).length >= 2);
    if (screenshot) await terminal.screenshot({path: screenshot + '-terminal.png'});
    stage = 'logout revocation';
    await account.bringToFront(); await account.locator('#logout').click(); await account.waitForURL(config.Origin + '/login');
    await terminal.waitForFunction(() => document.getElementById('terminal').childElementCount === 0);
    assert.deepEqual(errors, []);
    console.log('Interactive demo browser: MFA, a server account, terminal input and logout passed.');
  }
} catch (error) {
  // Never reflect Playwright request/fill diagnostics containing fixture data.
  console.error('Demo stage failed:', stage, error.name);
  process.exitCode = 1;
} finally {
  clearInterval(timer);
  await browser.close();
}
