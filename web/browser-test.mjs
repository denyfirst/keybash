import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pasteBytes } from './paste.mjs';

const config = JSON.parse(readFileSync(0, 'utf8'));
const url = new URL(config.Origin);
assert.equal(url.protocol, 'https:');
assert.equal(url.hostname, '127.0.0.1');
if (typeof config.Code!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(config.Code)) throw new Error('invalid lab input');
// Isolated synthetic fixture certificate only; no user/system trust changes.
// WebGL off: these steps read the text the page draws, the GPU renderer's
// fallback; terminal-gpu-browser-test.mjs covers the GPU itself.
const browser = await chromium.launch({headless:true,args:['--disable-3d-apis'],...(process.env.KEYBASH_BROWSER_CHANNEL ? { channel: process.env.KEYBASH_BROWSER_CHANNEL } : {}) });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 850 } });
const page = await context.newPage();
const outbound = [], errors = [];
page.on('request', request => { if (!request.url().startsWith(config.Origin + '/')) outbound.push('unexpected origin'); });
page.on('pageerror', () => errors.push('browser script failure'));
await context.addInitScript(() => {
  // Deterministic permission/OSC test, without reading or overwriting the
  // workstation's real clipboard. Linux CI also exercises the native API.
  globalThis.labClipboard = { text: 'clipboard-sentinel', writes: 0, denied: false };
  if (navigator.platform.includes('Win')) {
    Object.defineProperty(navigator, 'clipboard', { value: {
      async readText() { if (labClipboard.denied) throw new Error('permission denied'); return labClipboard.text; },
      async writeText(text) { if (labClipboard.denied) throw new Error('permission denied'); labClipboard.text = text; labClipboard.writes++; }
    } });
  }
});
async function visible(text) {
  await page.locator('.xterm-rows').filter({ hasText: text }).waitFor({ timeout: 10000 });
}
async function paste(text) {
  await page.locator('#terminal').evaluate((element, text) => {
    const data = new DataTransfer(); data.setData('text/plain', text);
    element.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data }));
  }, text);
}
// Nearly 32 KiB of script, 800 lines that each count one and a last that
// prints the count. With bracketed paste's marks it is still under the limit.
const many = ['n=0', ...Array.from({ length: 800 }, (_, i) => `n=$((n+1)) # ${String(i + 1).padStart(4, '0')} ${'x'.repeat(21)}`), "printf 'KB_%s\\n' \"LINES_$n\""].join('\n');
assert(pasteBytes(many, true) > 32000 && pasteBytes(many, true) <= 32768, 'the long paste is not near the limit');
async function command(text) {
  await page.locator('.xterm-helper-textarea').focus();
  await page.keyboard.insertText(text); await page.keyboard.press('Enter');
}
// Bash asks for bracketed paste at its prompt and takes that back while a
// command runs, so a paste that counts on it waits for the prompt: the last
// words on the screen, or its only ones.
async function prompted(only = false) {
  await page.waitForFunction(only => {
    const text = document.querySelector('.xterm-rows').innerText.trim();
    return only ? text === 'keybash-lab>' : text.endsWith('keybash-lab>');
  }, only, { timeout: 10000 });
}
async function selectAndCopy(text) {
  const box=await page.locator('.xterm-rows > div').filter({hasText:text}).first().boundingBox();
  assert(box);
  await page.mouse.move(box.x+1,box.y+box.height/2);
  await page.mouse.down();
  await page.mouse.move(box.x+text.length*8,box.y+box.height/2,{steps:8});
  await page.mouse.up();
  await page.getByRole('button',{name:'Copy',exact:true}).click();
}
try {
  await page.goto(config.Origin);
  await page.locator('#code').fill(config.Code);
  await page.getByRole('button', { name: 'Open session' }).click();
  await page.locator('#status').filter({ hasText: /^Connected$/ }).waitFor();
  await visible(config.Mode === 'linux' ? 'keybash-lab>' : '');
  // Without WebGL the page's own text draws the terminal, and says so.
  assert.equal(await page.evaluate(() => document.body.dataset.renderer ?? null), null, 'the GPU renderer claimed a browser without WebGL');
  assert.equal(await page.locator('#code').inputValue(), '');
  // The row of keys is for a finger (phone-browser-test.mjs): not here.
  assert.deepEqual([await page.locator('.keys button:enabled').count(), await page.locator('.keys').isVisible()], [7, false], 'a computer shows a phone\'s keys');
  const cookies = await context.cookies();
  assert(cookies.some(cookie => cookie.name === '__Host-keybash-lab' && cookie.httpOnly && cookie.secure && cookie.sameSite === 'Strict'));
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);

  // The text size: − and + step it, and so do Ctrl+=, Ctrl+− and Ctrl+0 in
  // the terminal; each size gives the terminal the columns it leaves.
  const columns = async () => Number((await page.locator('#size').innerText()).split(' × ')[0]);
  const sized = async (percent, pixels) => {
    await page.locator('#text-percent').filter({ hasText: new RegExp(`^${percent}%$`) }).waitFor();
    await page.waitForFunction(pixels => parseFloat(getComputedStyle(document.querySelector('.xterm-rows')).fontSize) === pixels, pixels);
    assert.equal(await page.getByRole('button', { name: `Text size ${percent}%`, exact: true }).count(), 1);
  };
  await sized(100, 13);
  const wide = await columns();
  await page.getByRole('button', { name: 'Larger text', exact: true }).click();
  await sized(110, 14);
  await page.waitForFunction(wide => Number(document.getElementById('size').textContent.split(' × ')[0]) < wide, wide);
  // A click gives the keys back to the terminal.
  const typing = () => page.evaluate(() => document.activeElement?.classList.contains('xterm-helper-textarea') ?? false);
  assert.equal(await typing(), true, 'a click on + keeps the keys from the terminal');
  await page.keyboard.press('Control+Minus'); await sized(100, 13);
  await page.keyboard.press('Control+Minus'); await sized(90, 12);
  await page.getByRole('button', { name: 'Smaller text', exact: true }).click(); await sized(80, 10);
  assert.equal(await page.getByRole('button', { name: 'Smaller text', exact: true }).isDisabled(), true, 'the smallest size can still be made smaller');
  assert.equal(await typing(), true, 'a click on − keeps the keys from the terminal');
  for (const percent of [90, 100, 110, 125, 150, 175, 200]) { await page.keyboard.press('Control+Equal'); await sized(percent, Math.round(13 * percent / 100)); }
  assert.equal(await page.getByRole('button', { name: 'Larger text', exact: true }).isDisabled(), true, 'the largest size can still be made larger');
  await page.keyboard.press('Control+Equal'); await sized(200, 26);
  await page.keyboard.press('Control+0'); await sized(100, 13);
  // From the keyboard the button keeps them.
  await page.getByRole('button', { name: 'Larger text', exact: true }).focus(); await page.keyboard.press('Enter'); await sized(110, 14);
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'text-larger', 'Enter on + moved the keys away');
  await page.getByRole('button', { name: 'Text size 110%', exact: true }).click(); await sized(100, 13);
  assert.equal(await typing(), true, 'a click on the percentage keeps the keys from the terminal');
  // xterm's first measure of a cell may differ from a later one by a hair,
  // which can make one column of the window's width.
  await page.waitForFunction(wide => Math.abs(Number(document.getElementById('size').textContent.split(' × ')[0]) - wide) <= 1, wide);
  assert.deepEqual(errors, []);

  if (config.Mode === 'linux') {
    // History: the first of 3,000 lines is still there to scroll back to.
    await command("seq -f 'kb-history-%05g' 1 3000");
    await visible('kb-history-03000');
    // Shift+PageUp scrolls a page back, as in other terminals.
    await page.locator('.xterm-helper-textarea').focus();
    for (let i = 0; i < 200 && !(await page.locator('.xterm-rows').innerText()).includes('kb-history-00001'); i++) await page.keyboard.press('Shift+PageUp');
    assert((await page.locator('.xterm-rows').innerText()).includes('kb-history-00001'), 'the first of 3,000 lines was not kept to scroll back to');
    await command('clear');
    await command("printf '\\u0259\\u0131\\u00f6\\u00fc\\u00e7\\u015f\\u011f\\n'");
    await visible('əıöüçşğ');
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await selectAndCopy('əıöüçşğ');
    assert((await page.evaluate(()=>navigator.clipboard.readText())).includes('əıöüçşğ'));
    await page.evaluate(() => navigator.clipboard.writeText('clipboard-sentinel'));
    await command("printf '\\033]52;c;YXR0YWNr\\a'");
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'clipboard-sentinel');
    await command("printf '%s\\n' '<img src=x onerror=alert(1)>'");
    await visible('<img src=x onerror=alert(1)>');
    assert.equal(await page.locator('#terminal img').count(), 0);
  } else {
    await paste('Azərbaycan əıöüçşğ'); await visible('Azərbaycan');
    await selectAndCopy('Azərbaycan əıöüçşğ');
    assert((await page.evaluate(()=>labClipboard.text)).includes('Azərbaycan'));
    if (process.env.KEYBASH_SCREENSHOT) await page.screenshot({ path: process.env.KEYBASH_SCREENSHOT, fullPage: true });
    await page.locator('.xterm-helper-textarea').focus();
    await page.keyboard.insertText('\x1b]52;c;YXR0YWNr\x07');
    assert.equal(await page.evaluate(() => labClipboard.writes), 1);
    await paste('<img src=x onerror=alert(1)>'); await visible('<img');
    assert.equal(await page.locator('#terminal img').count(), 0);
  }
  await paste('PASTE_REVIEW_ONE\nPASTE_REVIEW_TWO');
  await page.locator('#paste-review').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#paste-preview').inputValue(), 'PASTE_REVIEW_ONE\nPASTE_REVIEW_TWO');
  assert.equal(await page.locator('#paste-removed').isVisible(), false);
  assert(!(await page.locator('.xterm-rows').innerText()).includes('PASTE_REVIEW_ONE'));
  // Close/reopen in one task: the old queued close must not clear the new
  // review. Unsafe-looking input remains a review decision, including bidi.
  await page.evaluate(() => {
    document.getElementById('cancel-paste').click();
    const data = new DataTransfer(); data.setData('text/plain', 'hidden\u202e\x1b[201~');
    document.getElementById('terminal').dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data }));
  });
  assert(!(await page.locator('.xterm-rows').innerText()).includes('PASTE_REVIEW_ONE'));
  await page.locator('#paste-review').waitFor({ state: 'visible' });
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  assert.equal(await page.locator('#paste-preview').inputValue(), 'hidden\\u202e[201~');
  assert(await page.locator('#paste-removed').isVisible(), 'the review does not say what was taken out');
  assert.equal(await page.locator('#paste-removed').innerText(), 'One control character was taken out: the server would have taken it for a key you pressed.');
  await page.getByRole('button', { name: 'Cancel' }).click();
  await paste('\x1b\x07');
  await page.locator('#notice').filter({ hasText: 'only control characters' }).waitFor();
  assert.equal(await page.locator('#paste-review').isVisible(), false);
  // The real key: one paste of the browser's own, and nothing sent for it. The
  // text itself, which may be the workstation's clipboard, is not looked at.
  await page.evaluate(() => {
    globalThis.labKeys = { pastes: 0, sent: [] };
    addEventListener('paste', event => { labKeys.pastes++; event.preventDefault(); event.stopImmediatePropagation(); }, { capture: true, once: true });
    const send = WebSocket.prototype.send;
    WebSocket.prototype.send = function (data) { if (data instanceof Uint8Array) labKeys.sent.push(...data); return send.call(this, data); };
  });
  await page.locator('.xterm-helper-textarea').focus();
  await page.keyboard.press('Control+v');
  await page.waitForFunction(() => labKeys.pastes === 1);
  await page.keyboard.press('Control+l');
  await page.waitForFunction(() => labKeys.sent.length > 0);
  assert.deepEqual(await page.evaluate(() => labKeys.sent), [0x0c], 'Ctrl+V reached the server as a key');
  // An end of the paste's own marks never reaches the server inside a text.
  await paste('KB_ESCAPE\x1b[201~');
  await page.getByRole('button', { name: 'Send to terminal' }).click();
  await visible('KB_ESCAPE[201~');
  const sent = await page.evaluate(() => String.fromCharCode(...labKeys.sent));
  assert(/^\x0c(?:\x1b\[200~)?KB_ESCAPE\[201~(?:\x1b\[201~)?$/.test(sent), 'a paste sent other than its text');
  await paste('a'.repeat(32769));
  await page.locator('#notice').filter({ hasText: '32 KiB' }).waitFor();

  if (config.Mode === 'linux') {
    await page.keyboard.press('Control+c'); await command('clear'); await prompted(true);
    // Native clipboard in a fresh headless Linux browser, never the user's OS.
    await page.evaluate(() => navigator.clipboard.writeText('KB_KEY_ONE\nKB_KEY_TWO'));
    await page.keyboard.press('Control+v');
    await page.locator('#paste-review').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#paste-preview').inputValue(), 'KB_KEY_ONE\nKB_KEY_TWO');
    await page.getByRole('button', { name: 'Cancel' }).click();
    await page.evaluate(() => navigator.clipboard.writeText("printf 'KB_%s\\n' 'PASTE'"));
    await page.getByRole('button', { name: 'Paste', exact: true }).click();
    await page.waitForTimeout(100);
    assert(!(await page.locator('.xterm-rows').innerText()).includes('KB_PASTE'));
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Enter');
    await visible('KB_PASTE'); await prompted();
    await paste("printf 'KB_%s\\n' 'MULTILINE'\nprintf 'KB_%s\\n' 'END'");
    await page.getByRole('button', { name: 'Send to terminal' }).click();
    // Bash bracketed paste does not execute until explicit Enter.
    assert(!(await page.locator('.xterm-rows').innerText()).includes('KB_MULTILINE'));
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Enter');
    await visible('KB_MULTILINE'); await visible('KB_END'); await prompted();
    // Nearly 32 KiB reaches Bash whole: each of its 800 lines runs.
    await paste(many);
    await page.getByRole('button', { name: 'Send to terminal' }).click();
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Enter');
    await page.locator('.xterm-rows').filter({ hasText: 'KB_LINES_800' }).waitFor({ timeout: 30000 });
    // Bash asked for bracketed paste, so one byte under 32 KiB of text, with
    // the marks, is over: it is refused whole and nothing is sent. The sleep
    // makes a paste that does not wait for the prompt fail every time.
    await command('sleep 0.5; clear'); await prompted(true);
    await page.evaluate(() => { document.getElementById('notice').textContent = ''; });
    await paste('KB_OVER' + 'a'.repeat(32757 - 7));
    await page.locator('#notice').filter({ hasText: '32 KiB' }).waitFor();
    assert(!(await page.locator('.xterm-rows').innerText()).includes('KB_OVER'), 'a paste over the limit was sent');
    await page.setViewportSize({ width: 1450, height: 900 });
    await page.waitForTimeout(200);
    await command('stty size');
    const size = (await page.locator('#size').innerText()).split(' × ').map(Number);
    await visible(`${size[1]} ${size[0]}`);
    // A larger text size gives the server fewer columns and rows.
    await page.getByRole('button', { name: 'Larger text', exact: true }).click();
    await page.getByRole('button', { name: 'Larger text', exact: true }).click();
    await page.locator('#text-percent').filter({ hasText: /^125%$/ }).waitFor(); await page.waitForTimeout(300);
    await command('clear'); await command('stty size');
    const larger = (await page.locator('#size').innerText()).split(' × ').map(Number);
    assert(larger[0] < size[0] && larger[1] < size[1], 'a larger text size left as many cells');
    await visible(`${larger[1]} ${larger[0]}`);
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Control+0');
    await page.locator('#text-percent').filter({ hasText: /^100%$/ }).waitFor(); await page.waitForTimeout(300);
    await command("stty -echo; bash --noprofile --norc -c 'printf \"KB_%s\\n\" INTERRUPT; exec sleep 30'");
    await visible('KB_INTERRUPT');
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Control+c');
    await command("printf 'KB_%s\\n' 'AFTER_INTERRUPT'"); await visible('KB_AFTER_INTERRUPT');
  } else {
    await paste('APPROVED_ONE\nAPPROVED_TWO');
    await page.getByRole('button', { name: 'Send to terminal' }).click();
    await visible('APPROVED_ONE'); await visible('APPROVED_TWO');
    // Nearly 32 KiB arrives whole: the fixture echoes it back to its last line.
    await paste(many);
    await page.getByRole('button', { name: 'Send to terminal' }).click();
    await visible('"LINES_$n"');
    await page.evaluate(() => { labClipboard.denied = true; });
    await page.getByRole('button', { name: 'Paste', exact: true }).click();
    await page.locator('#clipboard-panel').waitFor({ state: 'visible' });
    await page.locator('#clipboard-text').fill('FALLBACK_PANEL');
    await page.getByRole('button', { name: 'Review paste' }).click(); await visible('FALLBACK_PANEL');
  }
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await page.locator('#status').filter({ hasText: 'Not connected' }).waitFor();
  await page.waitForTimeout(100);
  assert(!(await context.cookies()).some(cookie => cookie.name === '__Host-keybash-lab'));
  assert.equal(await page.locator('#terminal').innerText(),'');
  assert.deepEqual(outbound, []); assert.deepEqual(errors, []);
  console.log(`Browser lab passed (${config.Mode === 'linux' ? 'Linux Bash PTY + Chromium' : 'synthetic SSH + Edge; clipboard mocked'})`);
} finally { await context.close(); await browser.close(); }
