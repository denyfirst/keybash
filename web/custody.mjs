import { systems } from '/systems.mjs';
import { clockGap, clockWords, sixDigits, waitWords } from '/clock.mjs';
import { whenAway } from '/away.mjs';
import { comeBack, sortGiven } from '/certificate.mjs';
import { dateText, momentText, utcDateText } from '/session-ends.mjs';
import { pageKey, pageKeyMissing } from '/page-key.mjs';
import { hasUnseen, replaceUnseen, withMarks } from '/unseen.mjs';
const $ = id => document.getElementById(id);
let csrf = '', busy = false, pendingDelete = null, remoteEnabled = false, setupRequired = false, role = 'user', pendingPerson = null, pendingServer = null, scanned = null, self = '', myName = '';
// Who this Keybash is for (ADR 0021), told to administrators only: 'ask'
// until the first answer, then 'personal' or 'team'. It changes which pages
// show, never what the server allows.
let useMode = '';
const personal = () => role === 'admin' && useMode === 'personal';
// The page's answer goes where the person is looking: into the open sheet
// that asked, or under the page.
const notice = text => {
  const sheet = [...document.querySelectorAll('dialog[open] .dialog-notice')].at(-1);
  if (sheet) { sheet.textContent = text; $('notice').textContent = ''; } else $('notice').textContent = text;
};
const dialogNotice = text => document.querySelectorAll('.dialog-notice').forEach(el => { el.textContent = text; });
const sections = ['enroll', 'challenge', 'recovery', 'choose', 'vault'];
const idOK = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
// A typed password or code leaves the page as soon as it is sent, and once the
// page has been out of view for a while (away.mjs).
function clearInputs() {
  document.querySelectorAll('input[type=password], input[autocomplete=one-time-code], #certificate-key').forEach(el => { el.value = ''; });
  document.querySelectorAll('.code-boxes').forEach(box => { box.dataset.filled = '0'; });
}
// The six boxes follow the one field: digits only, the next box lit. Where the
// code is asked for to sign in or confirm a change ([data-code]), the form goes
// as the sixth digit arrives, typed, pasted or filled in, and a letter turns
// the boxes into one plain field for a recovery code, as the switch under them
// does. Setting up a phone keeps its own button.
function codeMode(holder, mode) {
  const field = holder.querySelector('.code-boxes > input');
  holder.dataset.code = mode; field.inputMode = mode === 'recovery' ? 'text' : 'numeric';
  field.value = ''; field.parentElement.dataset.filled = '0';
}
document.querySelectorAll('.code-boxes > input').forEach(field => field.addEventListener('input', event => {
  const holder = field.closest('[data-code]');
  if (holder?.dataset.code === 'recovery') return;
  if (holder && /[A-Za-z_]/.test(field.value)) { const typed = field.value.trim(); codeMode(holder, 'recovery'); field.value = typed; return; }
  const digits = field.value.replace(/[^0-9]/g, '').slice(0, 6);
  if (field.value !== digits) field.value = digits;
  field.parentElement.dataset.filled = String(digits.length);
  if (holder && digits.length === 6 && !event.inputType?.startsWith('delete')) field.form?.requestSubmit();
}));
document.querySelectorAll('.code-switch').forEach(button => button.addEventListener('click', () => {
  const holder = button.closest('[data-code]');
  codeMode(holder, holder.dataset.code === 'recovery' ? 'phone' : 'recovery'); holder.querySelector('.code-boxes > input').focus();
}));
// The MFA seed, as a QR code and as text, is on screen only while it is
// needed and the page is in view.
const qrOK = rows => Array.isArray(rows) && rows.length >= 21 && rows.length <= 57 && (rows.length - 17) % 4 === 0 && rows.every(row => typeof row === 'string' && row.length === rows.length && /^[01]+$/.test(row));
function hideSeed() {
  if (!$('seed-panel')) return;
  $('seed').replaceChildren(); $('seed-qr').replaceChildren(); $('seed-qr').removeAttribute('viewBox');
  $('seed-panel').hidden = true; $('qr-start').hidden = false; $('seed-panel').querySelector('details').open = false;
}
function showSeed(secret, rows) {
  // One path of dark runs, drawn by DOM calls; four modules of white margin.
  let d = '';
  rows.forEach((row, y) => { for (const run of row.matchAll(/1+/g)) d += `M${run.index} ${y}h${run[0].length}v1h-${run[0].length}z`; });
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path'); path.setAttribute('d', d);
  $('seed-qr').setAttribute('viewBox', `-4 -4 ${rows.length + 8} ${rows.length + 8}`); $('seed-qr').replaceChildren(path);
  $('seed').replaceChildren(...secret.match(/.{4}/g).map(group => { const span = document.createElement('span'); span.textContent = group; return span; }));
  $('qr-start').hidden = true; $('seed-panel').hidden = false;
}
function clearAll() {
  clearInputs(); hideSeed(); csrf = ''; pendingPerson = null; pendingServer = null; scanned = null; pendingDelete = null;
  for (const id of ['account', 'account-name', 'focus-account', 'access', 'people', 'person-code', 'servers', 'server-networks', 'server-card', 'accounts', 'person-card', 'person-access', 'key-command', 'server-name-now', 'server-system-now', 'requests-waiting', 'account-who']) if ($(id)) $(id).textContent = '';
  document.querySelectorAll('.avatar').forEach(avatar => { avatar.textContent = ''; });
  document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
  if ($('recovery-codes')) $('recovery-codes').value = '';
  if ($('update-notice')) { $('update-notice').hidden = true; $('rail-update').hidden = true; $('update-notice-text').textContent = ''; knownUpdate = ''; }
  if ($('certificate-notice')) { $('certificate-notice').hidden = true; $('rail-certificate').hidden = true; $('certificate-notice-text').textContent = ''; knownCertificate = null; }
  if ($('backup-notice')) { $('backup-notice').hidden = true; $('rail-backup').hidden = true; backupFailed = false; }
  for (const id of sections) if ($(id)) $(id).hidden = true;
  delete document.body.dataset.stage; delete document.body.dataset.loaded;
}
// The gap between the Keybash server's clock and this device's, from the
// server's latest answer (clock.mjs). A refused six-digit code is said with
// it; a recovery code does not follow the time, so it blames no clock.
let serverGap = 0;
function codeRefused(error, code) {
  if (error?.status === 401 && sixDigits(code)) error.clock = true;
  return error;
}
const withClock = (words, error) => error?.clock ? [words, clockWords(serverGap)].filter(Boolean).join(' ') : words;
async function request(path, method = 'GET', value, proved = false, again = false) {
  const controller = new AbortController(), asked = csrf;
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const headers = { 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': pageKey() };
    if (method !== 'GET') headers['Content-Type'] = 'application/json';
    // A question says which session it is asked in too, but for the one that
    // learns it: the server answers nothing of another person's.
    if (method !== 'GET' || csrf && path !== '/api/session') headers['X-Keybash-CSRF'] = csrf;
    const response = await fetch(path, { method, headers, body: value === undefined ? undefined : JSON.stringify(value), credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal });
    serverGap = clockGap(response.headers.get('Date'), Date.now());
    // 428: this action needs a factor proved in the last ten minutes, and some
    // one proved for them alone. Ask for the code once, then send the same
    // request again.
    if (response.status === 428 && !proved) { clearTimeout(timer); await stepUp(provedAlone(path)); return request(path, method, value, true, again); }
    if (!again && csrf && (response.status === 401 && method === 'GET' || response.status === 403 && method !== 'GET') && await goesOn(path, asked, method === 'GET')) { clearTimeout(timer); return request(path, method, value, proved, true); }
    if (!response.ok) throw Object.assign(new Error('request refused'), { status: response.status, wait: Number(response.headers.get('Retry-After')) });
    if (response.status === 204) return null;
    if (response.headers.get('Content-Type') !== 'application/json; charset=utf-8') throw new Error('invalid response');
    const reader = response.body.getReader(); const chunks = []; let size = 0;
    while (true) {
      const { value: part, done } = await reader.read(); if (done) break;
      size += part.byteLength; if (size > 512 * 1024) { await reader.cancel(); throw new Error('response too large'); }
      chunks.push(part);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const part of chunks) { bytes.set(part, offset); offset += part.length; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } finally { clearTimeout(timer); }
}
// What changes where alerts go, and what gives this account another way to sign
// in: a proof given for something else allows neither (ADR 0024, ADR 0022).
const provedAlone = path => path.startsWith('/api/alerts/') || ['/api/mfa/recovery', '/api/mfa/reset', '/api/passkeys/options'].includes(path);
// The session this page was opened in is over: it ended, or somebody signed in
// in another tab. Nothing of the first person's stays, and the page opens
// again for whoever is signed in now, or asks who it is.
function startAgain() { clearAll(); location.replace('/'); }
// Whose session this browser holds by now: the one this page knows ('same'), a
// newer one of the same person's ('renewed'), which the page goes on in, or
// somebody else's ('other'). New recovery codes, another phone and a new
// sign-in each give a person a new session, in all their tabs: nothing they
// have typed, or are shown only once, is lost to that. One that ended is told
// by the question itself.
async function sessionNow() {
  const now = await request('/api/session');
  if (!/^[A-Za-z0-9_-]{43}$/.test(now?.csrf ?? '')) throw new Error('invalid session');
  if (now.csrf === csrf) return 'same';
  if (now.username !== myName || now.role !== role || now.stage !== 'ready' || document.body.dataset.stage !== 'ready' && $('recovery').hidden) return 'other';
  csrf = now.csrf; return 'renewed';
}
// After a refusal: whether to ask again, because the same person goes on in a
// newer session than the one the question was asked in. If not, the page starts
// again for somebody else, or when the session is over, which is what ended
// says such a refusal means.
async function goesOn(path, asked, ended) {
  let over = ended;
  // The question that learns the session is not asked again; signing out is.
  if (path !== '/api/session' || !ended) {
    // Two questions may learn it at once: what counts is the word by now.
    const now = csrf === asked ? await sessionNow().catch(() => '') : '';
    over = now === 'other' || ended && csrf === asked;
  }
  if (over && csrf) startAgain();
  return !over && csrf !== '' && csrf !== asked;
}
// A file the server sends after a change's checks (a backup's copy, ADR
// 0015): asked like a change, with the same headers and a code first when
// the server wants one, and taken only as bytes, up to limit.
async function requestFile(path, limit, proved = false, again = false) {
  const controller = new AbortController(), asked = csrf;
  const timer = setTimeout(() => controller.abort(), 120000);
  try {
    const headers = { 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': pageKey(), 'Content-Type': 'application/json', 'X-Keybash-CSRF': csrf };
    const response = await fetch(path, { method: 'POST', headers, body: '{}', credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal });
    if (response.status === 428 && !proved) { clearTimeout(timer); await stepUp(); return requestFile(path, limit, true, again); }
    if (response.status === 403 && !again && await goesOn(path, asked, false)) { clearTimeout(timer); return requestFile(path, limit, proved, true); }
    if (!response.ok) throw Object.assign(new Error('request refused'), { status: response.status });
    if (response.headers.get('Content-Type') !== 'application/octet-stream') throw new Error('invalid response');
    const reader = response.body.getReader(); const chunks = []; let size = 0;
    while (true) {
      const { value: part, done } = await reader.read(); if (done) break;
      size += part.byteLength; if (size > limit) { await reader.cancel(); throw new Error('response too large'); }
      chunks.push(part);
    }
    if (size === 0) throw new Error('invalid response');
    return new Blob(chunks, { type: 'application/octet-stream' });
  } finally { clearTimeout(timer); }
}
// ── Passkeys (ADR 0022) ──────────────────────────────────────────────────
// Offered only when browsers reach this copy by a name, and only in a
// browser that has them. Every byte string goes to and from the server as
// unpadded base64url.
let passkeysOffered = false;
// This person signs in with passkeys only (ADR 0022, part 3): no code is
// asked of them, and none is offered.
let passkeysOnlyMine = false;
const passkeysHere = () => passkeysOffered && typeof window.PublicKeyCredential === 'function' && typeof navigator.credentials?.get === 'function';
function passkeyText(buffer) {
  let text = ''; for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
const passkeyBytes = text => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
// A value from the server: base64url for 1 to most bytes.
const passkeyValueOK = (text, most) => typeof text === 'string' && /^[A-Za-z0-9_-]+$/.test(text) && text.length % 4 !== 1 && text.length <= Math.ceil(most * 4 / 3);
const passkeyRPOK = rp => typeof rp === 'string' && rp === location.hostname;
// The browser's own refusals, said in words: a cancel or a timeout, a name
// the browser does not allow passkeys for, a passkey this device already has.
function passkeyRefusal(error) {
  if (error?.name === 'NotAllowedError' || error?.name === 'AbortError') return Object.assign(new Error('no passkey'), { status: 'passkey-unused' });
  if (error?.name === 'SecurityError') return Object.assign(new Error('name refused'), { status: 'passkey-name' });
  if (error?.name === 'InvalidStateError') return Object.assign(new Error('passkey here'), { status: 'passkey-here' });
  return error;
}
// A passkey's signature as the server reads it. Every passkey Keybash makes
// says whose it is (a discoverable credential), so its handle is required.
function passkeySigned(credential) {
  const response = credential?.response;
  if (!(response instanceof AuthenticatorAssertionResponse) || !response.userHandle) throw Object.assign(new Error('no handle'), { status: 'passkey-handle' });
  return { id: passkeyText(credential.rawId), client: passkeyText(response.clientDataJSON), auth: passkeyText(response.authenticatorData), signature: passkeyText(response.signature), handle: passkeyText(response.userHandle) };
}
// Asks the browser for a signature over the server's challenge.
async function passkeySign(options, allow, extra = {}) {
  if (!passkeyValueOK(options?.challenge, 32) || !passkeyRPOK(options.rp) || allow && (!Array.isArray(allow) || allow.length > 10 || !allow.every(id => passkeyValueOK(id, 1023)))) throw new Error('invalid passkey options');
  const publicKey = { challenge: passkeyBytes(options.challenge), rpId: options.rp, userVerification: 'required', timeout: 120000 };
  if (allow) publicKey.allowCredentials = allow.map(id => ({ type: 'public-key', id: passkeyBytes(id) }));
  try { return passkeySigned(await navigator.credentials.get({ publicKey, ...extra })); }
  catch (error) { throw passkeyRefusal(error); }
}
// Whether this person has a passkey to confirm with, asked when the step-up
// dialog opens. Not knowing leaves the code alone.
async function havePasskeys() {
  if (!passkeysHere()) return false;
  try { const data = await request('/api/passkeys'); return Array.isArray(data?.passkeys) && data.passkeys.length > 0; } catch { return false; }
}

// The step-up dialog: the second factor alone renews the fresh window. It
// settles the waiting action's request: resolved after the server accepts a
// code or a passkey, rejected on cancel or when the session has ended (five
// refusals end it, and the person signs in again). With once, what is typed is
// for the change that waits and no other (provedAlone).
let stepping = null;
function stepUp(once = false) {
  if (stepping) return stepping;
  stepping = new Promise((resolve, reject) => {
    const dialog = $('stepup-dialog'), input = $('stepup-code'), submit = $('stepup-submit'), passkey = $('stepup-passkey');
    let sending = false;
    const finish = error => {
      $('stepup-form').removeEventListener('submit', send); $('stepup-cancel').removeEventListener('click', cancel); dialog.removeEventListener('cancel', cancel); dialog.removeEventListener('close', cancel); passkey.removeEventListener('click', usePasskey);
      input.value = ''; input.parentElement.dataset.filled = '0'; $('stepup-error').textContent = ''; if (dialog.open) dialog.close(); stepping = null;
      if (error) reject(error); else resolve();
    };
    // A refusal from the server: the session may have ended with it.
    async function refused(error, words) {
      if (error.status === 401) {
        try { await request('/api/session'); }
        catch { finish(Object.assign(new Error('session ended'), { status: 'ended' })); startAgain(); return; }
        $('stepup-error').textContent = words;
      } else $('stepup-error').textContent = error.status === 429 ? 'Too many attempts. Wait a minute and try again.' : 'That could not be checked. Check your connection and try again.';
    }
    async function usePasskey() {
      if (sending) return;
      sending = true; submit.disabled = passkey.disabled = true; $('stepup-error').textContent = '';
      const only = dialog.dataset.only !== undefined, orCode = only ? '' : ', or enter the code';
      try {
        const options = await request('/api/reauth/passkey/options', 'POST', {});
        await request(once ? '/api/reauth/passkey/once' : '/api/reauth/passkey', 'POST', await passkeySign(options, options?.allow));
        finish(); return;
      } catch (error) {
        if (error.status === 'passkey-unused') $('stepup-error').textContent = `No passkey was used. Try again${orCode}.`;
        else if (error.status === 'passkey-name' || error.status === 'passkey-handle') $('stepup-error').textContent = errorMessage(error);
        // Removed meanwhile, as in another tab: the code is left.
        else if (error.status === 409 && !only) { delete dialog.dataset.passkey; $('stepup-error').textContent = 'You have no passkey any more. Enter the code.'; }
        else await refused(error, `That passkey was not accepted. Try another${orCode}.`);
      } finally { sending = false; submit.disabled = passkey.disabled = false; }
      if (stepping) (only ? passkey : input).focus();
    }
    async function send(event) {
      event.preventDefault();
      const code = input.value.trim(); input.value = ''; input.parentElement.dataset.filled = '0';
      if (sending || !code) return;
      sending = true; submit.disabled = true; $('stepup-error').textContent = '';
      try { await request(once ? '/api/reauth/once' : '/api/reauth', 'POST', { code }); finish(); return; }
      catch (error) { await refused(error, withClock('That code was not accepted. Enter the current code from the app: a code works only once.', codeRefused(error, code))); }
      finally { sending = false; submit.disabled = false; }
      if (stepping) input.focus();
    }
    function cancel(event) { event?.preventDefault(); finish(Object.assign(new Error('cancelled'), { status: 'cancelled' })); }
    $('stepup-form').addEventListener('submit', send); $('stepup-cancel').addEventListener('click', cancel); dialog.addEventListener('cancel', cancel); dialog.addEventListener('close', cancel); passkey.addEventListener('click', usePasskey);
    $('stepup-lasts').textContent = once ? 'Changes like this one ask every time.' : 'You won’t be asked again for 10 minutes.';
    codeMode(dialog, 'phone'); $('stepup-error').textContent = ''; submit.disabled = passkey.disabled = false; delete dialog.dataset.passkey; delete dialog.dataset.only;
    // With Passkeys only, a passkey alone confirms. Otherwise a person with
    // a passkey may confirm with it: the dialog says so once it knows.
    if (passkeysOnlyMine) { dialog.dataset.passkey = dialog.dataset.only = ''; dialog.showModal(); passkey.focus(); return; }
    dialog.showModal(); input.focus();
    void havePasskeys().then(have => { if (have && stepping && dialog.open) dialog.dataset.passkey = ''; });
  });
  return stepping;
}
function errorMessage(error) {
  if (error.status === 'cancelled') return 'Confirmation cancelled. Nothing changed.';
  if (error.status === 'no-storage') return pageKeyMissing;
  if (error.status === 'ended') return 'Too many wrong codes: this session was closed. Sign in again.';
  // Someone who has the password, and not the phone, makes the codes wait (ADR 0033).
  if (error.status === 'code-wait') return `Too many wrong codes were entered for your account, so the next one waits ${waitWords(error.wait)}. A recovery code works now. If the wrong codes were not yours, someone knows your password: change it once you are in, or ask an administrator to reset it.`;
  if (error.status === 'places') return 'There is no room for one more sign-in: Keybash keeps eight browsers for one person, and 128 in all. Nothing was used up. Sign out in another browser, or try again later.';
  if (error.status === 'passkey-unused') return 'No passkey was used, so nothing changed.';
  if (error.status === 'passkey-name') return 'This browser does not allow passkeys for this name. Use your password and authentication code.';
  if (error.status === 'passkey-here') return 'This device already has a passkey for your account. Use it, or remove it on the device first.';
  if (error.status === 'passkey-handle') return 'That passkey did not say whose it is. Use another one.';
  // Passkeys only (ADR 0022, part 3).
  if (error.status === 'passkeys-two') return 'Passkeys only needs two passkeys, so one lost device still leaves a way in. Add another first.';
  if (error.status === 'passkeys-kept') return 'Keep at least two passkeys while Passkeys only is on: add another, or turn it off first.';
  if (error.status === 'passkey-refused') return 'That passkey was not accepted. Try another one.';
  if (error.status === 'uses-passkeys-only') return 'They use Passkeys only, so a new password would not sign them in: they change it on Your account. If they lost their passkeys, reset their authenticator.';
  if (error.status === 'signin') return `That username and password did not sign you in.${passkeysOffered ? ' With Passkeys only, sign in with a passkey.' : ''}`;
  if (error.status === 'passkey-signin') return 'That passkey did not sign you in. It may have been removed: sign in with your password and authentication code.';
  if (error.status === 'passkey-full') return 'You have ten passkeys, the most Keybash keeps. Remove one first.';
  if (error.status === 'passkey-taken') return 'That passkey is on your account already, or you have ten. Nothing changed.';
  if (error.status === 'passkey-named') return 'A passkey’s name is 1 to 40 characters.';
  if (error.status === 'passkey-old') return 'This browser cannot hand over the passkey in the form Keybash reads. Update it and try again.';
  if (error.status === 'passkey-none') return 'No passkey was used. Try again, or sign in with your password.';
  if (error.status === 'code-shape') return 'That code is incomplete: it has 43 letters, digits, - and _. Paste the whole code again.';
  if (error.status === 'setup') return `The setup code was not accepted. Use the newest one-time code from your administrator: a new code replaces the old one, and a code expires after 72 hours.${role === 'admin' ? ' If you installed this Keybash, it is the bootstrap code from its terminal; once that expired, recover your account on the server (INSTALL.md, “Adding people”).' : ''}`;
  if (error.status === 'reset') return withClock('That did not match. Check your username, the newest code from your administrator and your current authentication code (or a recovery code). A code from your administrator works once, for 72 hours, and no more after five wrong authentication codes.', error);
  if (error.status === 'no-phone') return 'They have no authenticator to confirm a new password with, or they are blocked. Choose “Their authenticator” or “Both: start over”, or unblock them first.';
  if (error.status === 'invite') return 'The username or code was not accepted. Check both, and use the newest code: a new code replaces the old one, a code works once and expires after 72 hours. If you already chose your password with it, sign in instead.';
  if (error.status === 'taken') return 'That username is already taken. Choose another.';
  if (error.status === 'server-input') return 'Check the address and port: an IP address such as 192.168.1.20, and a port from 1 to 65535.';
  // The networks are named here, where they matter, rather than under the field.
  if (error.status === 'outside') return `That address is outside the networks this Keybash may reach${networks.length ? `: ${networks.join(', ')}` : ''}. To allow it, run upgrade.sh with --target-networks on the Keybash server.`;
  if (error.status === 'listed') return 'A server at that address and port is already listed.';
  if (error.status === 'changed') return 'The server shows another identity than the one you compared, or it is already listed. Read it again and compare.';
  if (error.status === 'unreachable') return 'No SSH server with an Ed25519 key answered there. Check the address and port, and that the server is on.';
  if (error.status === 'rdp-unreachable') return 'No RDP server answered there. Check the address and port, that the server is on, and that its firewall lets this Keybash in.';
  if (error.status === 'rdp-unfit') return 'An RDP server answered, but Keybash cannot use it: it must require Network Level Authentication and show a current certificate fit for a server.';
  if (error.status === 'print-differs') return 'That is not what the server shows, so nothing changed. Check that you ran the command on this server and copied the whole line. If it still differs, someone may be between Keybash and the server: do not connect.';
  if (error.status === 'print-shape') return 'Paste the whole line the command printed: it starts with SHA256: and has 64 more letters and digits.';
  if (error.status === 'until-bounds') return 'Choose a moment at least two minutes ahead and at most a year away.';
  if (error.status === 'last-admin') return 'At least one administrator must remain.';
  if (error.status === 'folder-taken') return 'A folder already has that name. Choose another.';
  if (error.status === 'folder-name') return 'A folder’s name is 1 to 60 characters, with no space at either end.';
  if (error.status === 'folder-full') return 'There are 64 folders already, the most Keybash keeps. Delete one first.';
  if (error.status === 'folder-gone') return 'That folder was deleted meanwhile. Choose another, or No folder.';
  if (error.status === 'account-taken') return 'This server already has an account with that name. Choose it from the list instead.';
  if (error.status === 'account-full') return 'That was not allowed: a server holds at most 16 accounts, and an auditor signs in to none.';
  if (error.status === 'account-taken-on') return 'One of those servers already has an account with that name, so nothing changed. Reload the page and choose again.';
  if (error.status === 'windows-name') return 'No desktop opens under that name. Type it as Windows does, for example ali, CORP\\ali or ali@corp.example. Signs such as / and * and letters such as ß and ı cannot be in it.';
  if (error.status === 'pick-none') return 'Choose at least one server.';
  if (error.status === 'proof-wrong') return 'That is not this account’s password, so nothing changed. Keybash records each wrong try.';
  if (error.status === 'address-changed') return 'The address changed while the server was read, so what it answered was dropped. Press the button again.';
  if (error.status === 'proof-limit') return 'Too many wrong passwords for this account in the last hour. Try again later.';
  if (error.status === 'ask-waiting') return 'A request of yours for this account waits already. Withdraw it on its card to ask again.';
  if (error.status === 'ask-alone') return 'Nobody but you could approve a request for this account, so it was not sent. Ask an administrator to name an approver.';
  if (error.status === 'ask-limit') return 'You have sent the most requests for now: eight may wait at once, and twenty go out in an hour. Withdraw one, or try later.';
  if (error.status === 'ask-gone') return 'You no longer need approval for this account, or an approved time runs already. Reload the page.';
  if (error.status === 'answer-clock') return 'Not approved: the server’s clock stands before the time this was asked, so Keybash cannot tell until when the access would last. Set the server’s clock right, then approve it again.';
  if (error.status === 'answer-stale') return 'This request no longer applies: it was answered, withdrawn or expired, or the person or the account changed. The list shows it as it is now.';
  if (error.status === 'alert-telegram') return 'Telegram would not take that. The chat is its number (a group’s or a channel’s starts with -100) or a public channel’s @name, and the token is the whole line @BotFather gave.';
  if (error.status === 'alert-password') return 'The saved password is for another mail server, port or username, so it was not sent. Type the password for this one.';
  if (error.status === 'alert-mail') return 'That was not taken. The mail server is a name, not an address, and the port 587 or 465. From and each of one to ten recipients is a bare address, like name@example.com, each once. Every field but a saved password is needed.';
  if (error.status === 403) return 'That is not allowed. Reload the page and try again.';
  if (error.status === 404) return 'That is not here any more. Reload the page.';
  if (error.status === 428) return 'This needs your authentication code. Try again.';
  if (error.status === 409) return 'The server details changed meanwhile. Reload the page and check again.';
  if (error.status === 429) return 'Too many attempts. Wait a moment.';
  if (error.status === 401) return withClock('Not accepted, or your session ended. Check the code, and sign in again if needed.', error);
  if (error.status === 400) return 'That input was not accepted. Check the name and the password.';
  return 'That did not go through. Check your connection and reload the page.';
}
// A page asked for while another still loads, or while something is being
// done, shows as soon as that has ended: the last one asked for. Other clicks
// do not wait.
// Signing out is taken at any time too, and goes before any page.
let nextPage = null, leaving = false;
function move(action) { if (busy) nextPage = action; else void run(action); }
function leave() { if (!busy) { void run(signOut); return; } leaving = true; notice('Signing out.'); }
async function run(action) {
  if (busy) return;
  busy = true; notice('');
  // The step-up dialog stays usable while the action that opened it waits.
  const buttons = [...document.querySelectorAll('button')].filter(el => !el.closest('#stepup-dialog') && el.id !== 'logout' && el.id !== 'focus-logout'); buttons.forEach(el => { el.disabled = true; });
  document.body.dataset.busy = '';
  try { await action(); } catch (error) { notice(errorMessage(error)); }
  finally { busy = false; delete document.body.dataset.busy; buttons.forEach(el => { el.disabled = false; }); }
  const next = nextPage; nextPage = null;
  if (leaving) { leaving = false; void run(signOut); return; }
  if (next && document.body.dataset.stage === 'ready') void run(next);
}
function bind(id, action) {
  $(id)?.addEventListener('submit', event => { event.preventDefault(); void run(action); });
}
function click(id, action) { $(id)?.addEventListener('click', () => { void run(action); }); }
// A copy says so on the button that made it, for a moment, where the person is
// looking; only a refusal is said in words under the page or the sheet.
const copyWords = new WeakMap(), copyTimers = new WeakMap();
function sayCopied(button) {
  const label = button.querySelector('.copy-label') ?? button;
  if (!copyWords.has(button)) copyWords.set(button, label.textContent);
  clearTimeout(copyTimers.get(button));
  label.textContent = 'Copied'; button.dataset.copied = '';
  copyTimers.set(button, setTimeout(() => { label.textContent = copyWords.get(button); delete button.dataset.copied; }, 1800));
}
async function copy(target, button) {
  const element = typeof target === 'string' ? $(target) : target, value = element?.value ?? element?.textContent;
  if (!value) return;
  try { await navigator.clipboard.writeText(value); if (button) sayCopied(button); else notice('Copied.'); }
  catch { if (element.select) element.select(); notice('The browser did not allow copying. Select the text and copy it yourself.'); }
}
// A command's own Copy, in the head of its box, copies that box's command.
document.addEventListener('click', event => {
  const chip = event.target.closest?.('.copy-chip'), command = chip?.closest('.command-box')?.querySelector('output');
  if (command) void run(() => copy(command, chip));
});
// The codes are shown once, and those from before are gone by then: until the
// person has saved them, the menu and Back lead nowhere.
async function showCodes(data) {
  if (!Array.isArray(data?.codes) || data.codes.length !== 10 || !data.codes.every(code => typeof code === 'string' && /^[A-Za-z0-9_-]{22}$/.test(code))) throw new Error('invalid codes');
  clearInputs(); hideSeed();
  sections.forEach(id => { $(id).hidden = id !== 'recovery'; });
  $('heading').textContent = 'Your recovery codes are ready';
  $('recovery-codes').value = data.codes.join('\n');
  await sessionNow().catch(() => {}); // the change gave this person a new session
}
const codesShown = () => $('recovery')?.hidden === false;
const codesFirst = () => notice('Save your recovery codes first. They are not shown again.');

// ── Pictures ─────────────────────────────────────────────────────────────
// Icons are drawn with DOM calls, like everything else the page builds.
const svgNS = 'http://www.w3.org/2000/svg';
// Lines of one weight, as on the menu, and the odd solid mark ('dot:').
const keyIcon = ['M8 11.4a4.6 4.6 0 1 1 0 9.2a4.6 4.6 0 1 1 0-9.2z', 'dot:M8 14.7a1.3 1.3 0 1 1 0 2.6a1.3 1.3 0 1 1 0-2.6z', 'M11.3 12.7L20 4', 'M16.6 7.4l2.4 2.4', 'M14.3 9.7l1.8 1.8'];
const icons = {
  // A folder's own actions: a pen, and a bin.
  rename: ['M4 20h4L19 9a2.1 2.1 0 0 0-3-3L5 17z', 'M14 8l3 3'],
  remove: ['M4.5 7h15M10 11v6M14 11v6M6.5 7l1 12a1.5 1.5 0 0 0 1.5 1.4h6a1.5 1.5 0 0 0 1.5-1.4l1-12M9.5 7V4.5h5V7'],
  // A person and their key: a passkey (ADR 0022).
  passkey: ['M9 4.2a3.4 3.4 0 1 1 0 6.8a3.4 3.4 0 1 1 0-6.8z', 'M3.4 19.6c.5-3.4 2.8-5.6 5.6-5.6 1.3 0 2.5.4 3.4 1.2', 'M17.2 10.2a2.4 2.4 0 1 1 0 4.8a2.4 2.4 0 1 1 0-4.8z', 'M17.2 15v5.4M17.2 17.9h1.9M17.2 20.1h1.4'],
  ssh: ['M5.6 4.5h12.8a2.6 2.6 0 0 1 2.6 2.6v9.8a2.6 2.6 0 0 1-2.6 2.6H5.6A2.6 2.6 0 0 1 3 16.9V7.1a2.6 2.6 0 0 1 2.6-2.6z', 'M3 8.6h18', 'M7 12.2l2.4 2-2.4 2', 'dot:M12.2 15.2h3.4a.6.6 0 0 1 .6.6v.7a.6.6 0 0 1-.6.6h-3.4a.6.6 0 0 1-.6-.6v-.7a.6.6 0 0 1 .6-.6z'],
  rdp: ['M5.4 4h13.2A2.4 2.4 0 0 1 21 6.4v8.2a2.4 2.4 0 0 1-2.4 2.4H5.4A2.4 2.4 0 0 1 3 14.6V6.4A2.4 2.4 0 0 1 5.4 4z', 'M9 20.5h6', 'M12 17v3.5', 'dot:M9.8 7.4l5.6 2.3-2.4.9-.9 2.4z'],
  play: ['dot:M8 6.3v11.4a1.2 1.2 0 0 0 1.8 1l9-5.7a1.2 1.2 0 0 0 0-2L9.8 5.3A1.2 1.2 0 0 0 8 6.3z'],
  password: ['M5 7h14a2.5 2.5 0 0 1 2.5 2.5v5A2.5 2.5 0 0 1 19 17H5a2.5 2.5 0 0 1-2.5-2.5v-5A2.5 2.5 0 0 1 5 7z', 'dot:M7.5 10.7a1.3 1.3 0 1 1 0 2.6a1.3 1.3 0 1 1 0-2.6z', 'dot:M12 10.7a1.3 1.3 0 1 1 0 2.6a1.3 1.3 0 1 1 0-2.6z', 'dot:M16.5 10.7a1.3 1.3 0 1 1 0 2.6a1.3 1.3 0 1 1 0-2.6z'],
  'ssh-key': keyIcon,
  // A key made here, with a spark: it waits to be put on its server.
  made: [...keyIcon, 'dot:M6 2.4l.8 1.9 1.9.8-1.9.8-.8 1.9-.8-1.9-1.9-.8 1.9-.8z'],
  key: keyIcon,
  back: ['M14.5 6l-6 6 6 6'],
  folder: ['M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z'],
  // Files' two directions: from the server to you, and from you to it.
  download: ['M12 4.5v11', 'M7.5 11l4.5 4.5 4.5-4.5', 'M5 19.5h14'],
  upload: ['M12 19.5v-11', 'M7.5 13L12 8.5l4.5 4.5', 'M5 4.5h14'],
  off: ['M7 12h10'],
  close: ['M7 7l10 10', 'M17 7L7 17'],
  chevron: ['M7.5 10l4.5 4.5 4.5-4.5'],
  // A person's term on an account (ADR 0016): blocked, or until a moment.
  lock: ['M7 10.5h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2z', 'M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5', 'dot:M12 13.6a1.4 1.4 0 0 1 .7 2.6v1.3a.7.7 0 0 1-1.4 0v-1.3a1.4 1.4 0 0 1 .7-2.6z'],
  clock: ['M12 3.75a8.25 8.25 0 1 1 0 16.5a8.25 8.25 0 1 1 0-16.5z', 'M12 7.5V12l3 2'],
  // A backup's copy: a box that keeps.
  archive: ['M4.7 4.5h14.6a1.2 1.2 0 0 1 1.2 1.2v2.1a1.2 1.2 0 0 1-1.2 1.2H4.7a1.2 1.2 0 0 1-1.2-1.2V5.7a1.2 1.2 0 0 1 1.2-1.2z', 'M5 9v9.5A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5V9', 'M10 13h4'],
  // Access on request (ADR 0019): a question, and the answer that lets in.
  ask: ['M5 4.5h14A1.5 1.5 0 0 1 20.5 6v9.5A1.5 1.5 0 0 1 19 17h-7l-4.5 3.5V17H5a1.5 1.5 0 0 1-1.5-1.5V6A1.5 1.5 0 0 1 5 4.5z', 'M10 9a2 2 0 1 1 2.9 1.8c-.6.3-.9.7-.9 1.3', 'dot:M12 13.35a.95.95 0 1 1 0 1.9a.95.95 0 1 1 0-1.9z'],
  approve: ['M12 3.2l6.8 2.6v5.4c0 4.3-2.8 7.9-6.8 9.4-4-1.5-6.8-5.1-6.8-9.4V5.8z', 'M9.3 12.1l1.9 1.9 3.6-3.8'],
  // Where alerts go (ADR 0024): a paper plane for Telegram, an envelope for mail.
  telegram: ['M20.6 4 3.4 10.8l5.9 2.3 2.3 6.4 3.3-4.2 4.5 3.2z', 'M9.3 13.1 20.6 4'],
  mail: ['M4.5 5.5h15A1.5 1.5 0 0 1 21 7v10a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17V7a1.5 1.5 0 0 1 1.5-1.5z', 'M3.6 6.6 12 13l8.4-6.4'],
  // Something that does not hold as it reads: a rule someone reaches around.
  alert: ['M10.6 4.6a1.6 1.6 0 0 1 2.8 0l7.2 12.8a1.6 1.6 0 0 1-1.4 2.4H4.8a1.6 1.6 0 0 1-1.4-2.4z', 'M12 9.6v3.8', 'dot:M12 15.6a1 1 0 1 1 0 2a1 1 0 1 1 0-2z'],
};
function glyph(name, className) {
  const svg = document.createElementNS(svgNS, 'svg');
  for (const [key, value] of [['viewBox', '0 0 24 24'], ['aria-hidden', 'true'], ['focusable', 'false'], ['class', className]]) svg.setAttribute(key, value);
  for (const part of icons[name]) {
    const [, tone, d] = part.match(/^(?:(dot):)?(.*)$/);
    const path = document.createElementNS(svgNS, 'path'); path.setAttribute('d', d);
    if (tone) path.setAttribute('class', `g-${tone}`);
    svg.append(path);
  }
  return svg;
}
// A system's mark: its own path in its own colour, or one of ours in line art.
function systemMark(name) {
  const mark = systems[name];
  const svg = document.createElementNS(svgNS, 'svg');
  for (const [key, value] of [['viewBox', '0 0 24 24'], ['aria-hidden', 'true'], ['focusable', 'false'], ['class', mark.path ? 'system-mark' : 'system-mark system-own']]) svg.setAttribute(key, value);
  for (const d of mark.path ? [mark.path] : mark.own) { const path = document.createElementNS(svgNS, 'path'); path.setAttribute('d', d); svg.append(path); }
  return svg;
}
// The tile takes the mark's colour; one too dark or too light for a scheme is
// drawn in ink there instead, so every mark stays visible.
function paintTile(tile, name) {
  const color = systems[name]?.color; tile.dataset.system = name;
  if (!/^#[0-9A-F]{6}$/.test(color ?? '')) return;
  tile.style.setProperty('--mark', color);
  const channel = i => { const c = parseInt(color.slice(i, i + 2), 16) / 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  const tone = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  if (tone < 0.05) tile.dataset.tone = 'dark'; else if (tone < 0.12) tile.dataset.tone = 'dim'; else if (tone > 0.45) tile.dataset.tone = 'light';
}
// A server's tile: the mark an administrator chose, its kind until then.
function serverTile(server, element = 'span') {
  const tile = document.createElement(element); tile.className = 'server-icon';
  if (systems[server.system]) { paintTile(tile, server.system); tile.append(systemMark(server.system)); }
  else tile.append(glyph(server.protocol === 'rdp' ? 'rdp' : 'ssh', 'server-glyph'));
  return tile;
}
function systemGrid(container, chosen, choose) {
  container.replaceChildren();
  for (const name of Object.keys(systems)) {
    const option = document.createElement('button'); option.type = 'button'; option.className = 'system-option';
    option.setAttribute('aria-pressed', String(name === chosen)); option.title = systems[name].title;
    const tile = document.createElement('span'); tile.className = 'server-icon'; paintTile(tile, name); tile.append(systemMark(name));
    const label = document.createElement('span'); label.className = 'system-label'; label.textContent = systems[name].title;
    option.append(tile, label); option.addEventListener('click', () => choose(name)); container.append(option);
  }
}
// An empty page shows what will live there: a small waiting terminal, or a key.
function emptyState(title, text, picture = 'terminal', action) {
  const box = document.createElement('div'); box.className = 'empty-state';
  const art = document.createElement('span'); art.setAttribute('aria-hidden', 'true');
  if (picture === 'terminal') {
    const cursor = document.createElement('span'); cursor.className = 'empty-cursor'; cursor.textContent = '▍';
    art.className = 'empty-art'; art.append('$ ', cursor);
  } else if (picture === 'folder') { art.className = 'empty-drive'; art.append(driveArt(null)); }
  else { art.className = 'empty-key'; art.append(glyph(picture === 'ask' ? 'ask' : 'key', 'server-glyph')); }
  box.append(art);
  const heading = document.createElement('p'); heading.className = 'empty-title'; heading.textContent = title;
  const body = document.createElement('p'); body.className = 'hint'; body.textContent = text;
  box.append(heading, body); if (action) box.append(action); return box;
}
// Who signs in where, as the prompt it opens to: a terminal's, or a desktop's.
function serverScreen(who, where, protocol, locked = false) {
  const screen = document.createElement('p'); screen.className = 'server-screen';
  const part = (className, text, hidden) => { const span = document.createElement('span'); span.className = className; span.textContent = text; if (hidden) span.setAttribute('aria-hidden', 'true'); return span; };
  screen.append(part('who', who), part('at', '@'), part('where', where));
  // A blocked account's line ends in a lock where the cursor would wait.
  if (locked) { screen.append(part('tail', protocol === 'rdp' ? ' · desktop ' : ' ~ $ ', true), glyph('lock', 'screen-lock')); return screen; }
  if (protocol === 'rdp') screen.append(part('tail', ' · desktop', true));
  else screen.append(part('tail', ' ~ $ ', true), part('cursor', '▍', true));
  return screen;
}
// A moment in the viewer's own time, "Thu 3 Dec, 18:00", with the year when
// it is not this one (ADR 0016), as an open session's bar writes it.
const momentWords = seconds => momentText(seconds, Date.now(), true);
// "3 Dec 2026, 18:00", for what happened once and is kept.
const dayAndTime = value => { const when = new Date(value); return `${dateText(when, true)}, ${when.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`; };
// How long is left of access that ends within the hour.
const soon = 3600;
function leftWords(seconds) {
  const left = seconds - Math.floor(Date.now() / 1000);
  return left < 60 ? 'Ends in under a minute' : `Ends in ${Math.ceil(left / 60)} min`;
}
// When a person's access to an account ends, as a chip: amber within the hour.
function untilChip(seconds) {
  const near = seconds - Math.floor(Date.now() / 1000) < soon;
  const chip = make('span', 'term-chip'); chip.dataset.term = near ? 'soon' : 'until';
  chip.title = `Access ends ${momentWords(seconds)}`;
  chip.append(glyph('clock', 'term-glyph'), make('span', '', near ? leftWords(seconds) : `Until ${momentWords(seconds)}`));
  return chip;
}
// A listed person's term on an account, or none.
const termOf = (account, person) => account.terms.find(t => t.person === person) ?? {};
// The same, short, inside a person's chip or beside their account.
function chipTerm(term) {
  const tag = make('span', 'chip-term');
  if (term.blocked) tag.append(glyph('lock', 'chip-glyph'), make('span', '', 'blocked'));
  else tag.append(glyph('clock', 'chip-glyph'), make('span', '', `until ${dateText(new Date(term.until * 1000))}`));
  tag.title = term.blocked ? 'Blocked on this account' : `Access ends ${momentWords(term.until)}`;
  return tag;
}
// Someone who needs approval (ADR 0019): within an approved time, until when
// it runs; otherwise that they ask.
const approvedNow = term => Number.isSafeInteger(term.open) && term.open > Date.now() / 1000;
function chipApproval(term) {
  const tag = make('span', 'chip-term'), open = approvedNow(term);
  tag.dataset.term = open ? 'approved' : 'approval';
  if (open) tag.append(glyph('clock', 'chip-glyph'), make('span', '', `approved until ${new Date(term.open * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`));
  else tag.append(glyph('ask', 'chip-glyph'), make('span', '', 'needs approval'));
  tag.title = open ? `A request approved lets them connect until ${momentWords(term.open)}` : 'Connects only within a time a request approved';
  return tag;
}
const make = (tag, className, text) => { const element = document.createElement(tag); if (className) element.className = className; if (text !== undefined) element.textContent = text; return element; };
const buttonIn = (parent, text, style, act) => { const b = make('button', style, text); b.type = 'button'; b.addEventListener('click', act); parent.append(b); return b; };
// A link inside the workspace: it changes the page without leaving it.
function pageLink(path, text, className) {
  const link = make('a', className, text); link.href = path; link.dataset.page = '';
  return link;
}
const kindWords = protocol => protocol === 'rdp' ? 'Desktop (RDP)' : 'Terminal (SSH)';
const dayOf = utcDateText;
// An IPv6 address is written in brackets before its port.
const hostPort = (host, port) => `${host.includes(':') ? `[${host}]` : host}:${port}`;

// ── Your servers: one card per account the person is on ─────────────────
// A row as the page gets it: the account, its server and whether it opens.
// Nothing else, and never a secret, so a row with any other field is refused.
const accessKeys = ['account', 'server', 'name', 'protocol', 'username', 'trust', 'unchecked', 'system', 'files', 'blocked', 'until', 'folder', 'ask', 'request', 'longest', 'reaches', 'denied', 'alone'];
// A person's term on the account (ADR 0016): blocked, and the moment their
// access ends, each absent when not set.
const termOK = (blocked, until) => (blocked === undefined || blocked === true) && (until === undefined || Number.isSafeInteger(until) && until > 0);
// What a server allows of file transfer (ADR 0011): only SSH, and absent when off.
const filesOK = (files, protocol) => files === undefined || protocol === 'ssh' && (files === 'download' || files === 'both');
const filesWords = { download: 'Download only', both: 'Upload and download' };
const accessRowOK = x => typeof x === 'object' && x !== null && Object.keys(x).every(key => accessKeys.includes(key)) && idOK(x.account) && idOK(x.server) &&
  typeof x.name === 'string' && x.name.length >= 1 && x.name.length <= 160 && ['ssh', 'rdp'].includes(x.protocol) && typeof x.username === 'string' && x.username.length >= 1 && x.username.length <= 128 &&
  ['verified', 'stopped', 'unavailable'].includes(x.trust) && (x.unchecked === undefined || x.unchecked === true && x.protocol === 'rdp') && (x.system === undefined || Object.hasOwn(systems, x.system)) && filesOK(x.files, x.protocol) &&
  termOK(x.blocked, x.until) && (x.folder === undefined || folderNameOK(x.folder)) && askOK(x);
// Access on request (ADR 0019): the times a request may ask for, in seconds.
const requestTimes = [900, 3600, 14400, 28800, 86400, 604800];
const timeWords = { 900: '15 minutes', 3600: '1 hour', 14400: '4 hours', 28800: '8 hours', 86400: '1 day', 604800: '7 days' };
// A reason as the gateway takes it: one line of 3 to 200 characters, no
// space at either end, and no control or invisible formatting character.
const reasonOK = text => typeof text === 'string' && text.trim() === text && [...text].length >= 3 && [...text].length <= 200 && !hasUnseen(text) && !text.includes('\uFFFD');
// One line, as typed: runs of spaces become one.
// Without what draws nothing, such as the mark a phone puts after some of its
// pictures: the server takes none of those in a name or a reason.
const oneLine = text => replaceUnseen(text.replace(/\s+/g, ' '), '').replace(/ +/g, ' ').trim();
// A card of an account the person needs approval for, outside an approved
// time: what their requests say of it, and nothing it would open.
const askOK = x => x.ask === undefined ? ['request', 'longest', 'reaches', 'denied', 'alone'].every(key => x[key] === undefined) :
  ['ask', 'waiting'].includes(x.ask) && (x.ask === 'waiting' ? idOK(x.request) : x.request === undefined) && requestTimes.includes(x.longest) &&
  Number.isInteger(x.reaches) && x.reaches >= 1 && x.reaches <= 256 && (x.denied === undefined || x.ask === 'ask' && (x.denied === '-' || reasonOK(x.denied))) &&
  (x.alone === undefined || x.alone === true && x.ask === 'ask') && x.blocked === undefined && x.until === undefined && x.files === undefined;
const trustWords = { verified: 'Ready', stopped: 'Server changed', unavailable: 'Unavailable' };
const blockedHelp = 'An administrator blocked your access to this server. Ask them if you need it again.';
const trustHelp = {
  stopped: 'This server now shows a different certificate, so Keybash will not connect and sends it no password. Your administrator can see this and has to check it.',
  unavailable: 'This server does not open right now: it is outside the networks Keybash may reach, or its certificate has ended. Your administrator can see this.',
};
function accessCard(row) {
  if (row.ask) return askCard(row);
  const card = make('article', 'server-card'); card.dataset.account = row.account; card.dataset.trust = row.trust;
  card.dataset.find = [row.name, row.username, row.folder ?? ''].join(' ').toLowerCase();
  if (row.blocked) card.dataset.access = 'blocked';
  const head = make('div', 'server-card-head'), titles = make('div', 'server-titles');
  titles.append(make('h3', 'server-name', row.name), make('p', 'server-kind', [kindWords(row.protocol), systems[row.system]?.title].filter(Boolean).join(' · ')));
  // A block says so before anything else the card could say.
  const state = row.blocked ? make('span', 'trust-state pill', 'Blocked') : make('span', 'trust-state pill', trustWords[row.trust]);
  state.dataset.trust = row.blocked ? 'blocked' : row.trust;
  head.append(serverTile(row), titles, state); card.append(head, serverScreen(row.username, row.name, row.protocol, row.blocked));
  if (row.until && !row.blocked) card.append(untilChip(row.until));
  const help = row.blocked ? blockedHelp : [trustHelp[row.trust], row.unchecked ? 'Not checked: your administrator added this desktop without comparing it on its own screen.' : ''].filter(Boolean).join(' ');
  if (help) card.append(make('p', 'server-help', help));
  if (row.trust === 'verified' && !row.blocked) {
    const actions = make('div', 'server-actions');
    // Each session opens in its own tab.
    const link = make('a', 'connect'); link.href = `/remote/${row.protocol}/${row.account}`; link.target = '_blank'; link.rel = 'noopener';
    link.append(glyph('play', 'button-glyph'), 'Connect'); actions.append(link);
    // Files, where the server allows it, opens in its own tab too.
    if (row.files) {
      const files = make('a', 'connect files-link'); files.href = `/remote/files/${row.account}`; files.target = '_blank'; files.rel = 'noopener';
      files.title = filesWords[row.files]; files.append(glyph('folder', 'button-glyph'), 'Files'); actions.append(files);
    }
    card.append(actions);
  }
  return card;
}
// An account one needs approval for (ADR 0019), outside an approved time: its
// server as on any card, with Ask for access, or Waiting and Withdraw while a
// request waits. An account on more than one server has a card on each, and
// asking from any asks for all.
function askCard(row) {
  const card = make('article', 'server-card ask-card'); card.dataset.account = row.account; card.dataset.access = row.ask;
  card.dataset.find = [row.name, row.username, row.folder ?? ''].join(' ').toLowerCase();
  const head = make('div', 'server-card-head'), titles = make('div', 'server-titles');
  titles.append(make('h3', 'server-name', row.name), make('p', 'server-kind', [kindWords(row.protocol), systems[row.system]?.title].filter(Boolean).join(' · ')));
  const state = make('span', 'trust-state pill', row.ask === 'waiting' ? 'Waiting' : 'Needs approval'); state.dataset.trust = row.ask;
  head.append(serverTile(row), titles, state); card.append(head, serverScreen(row.username, row.name, row.protocol));
  const all = row.reaches > 1 ? ` It signs in on ${row.reaches} servers, and approval opens all of them.` : '';
  if (row.ask === 'waiting') card.append(make('p', 'server-help', `Your request waits for an approver. Connect shows here once it is approved.${all}`));
  else if (row.alone) card.append(make('p', 'server-help', 'You need approval for this account, but nobody else could approve a request for it. Ask an administrator to name an approver.'));
  else {
    card.append(make('p', 'server-help', `Ask, and an approver can let you in for up to ${timeWords[row.longest]}.${all}`));
    if (row.denied) {
      const note = make('p', 'ask-denied'); note.append(make('strong', '', 'Your last request was not approved'));
      if (row.denied === '-') note.append('. You can ask again.'); else note.append(': ', make('q', '', row.denied));
      card.append(note);
    }
  }
  const actions = make('div', 'server-actions');
  if (row.ask === 'waiting') buttonIn(actions, 'Withdraw', 'secondary', () => { void run(() => withdrawAsk(row)); });
  else if (!row.alone) buttonIn(actions, 'Ask for access', 'ask-button', () => openAsk(row)).prepend(glyph('ask', 'button-glyph'));
  if (actions.childElementCount) card.append(actions);
  return card;
}
// The sheet asks for how long, up to the account's longest time, and why.
// Sending gives nothing, so it needs no code.
let askAt = null;
function openAsk(row) {
  if (busy) return;
  askAt = { account: row.account, name: row.username };
  dialogNotice(''); $('ask-form').reset();
  $('ask-title').textContent = `Ask for ${row.username}`;
  const where = row.reaches > 1 ? `${row.name} and ${row.reaches - 1} more ${row.reaches === 2 ? 'server' : 'servers'}` : row.name;
  $('ask-lead').textContent = `On ${where}. An approver or an administrator answers it; a request nobody answers expires after 24 hours.`;
  // The times are how long the access lasts once approved, not how long the
  // approvers have to answer: the sheet says so under them.
  const allowed = requestTimes.filter(t => t <= row.longest), first = allowed.includes(3600) ? 3600 : allowed[0];
  $('ask-times').replaceChildren(make('legend', '', 'How long you need it'), ...allowed.map(t => timeOption('ask-time', t, t === first)));
  $('ask-times-hint').textContent = `Your time starts when it is approved, not now. ${row.username} allows up to ${timeWords[row.longest] ?? 'its longest time'}.`;
  $('ask-dialog').showModal(); $('ask-reason').focus();
}
function timeOption(name, seconds, checked) {
  const label = make('label', 'time-option'), input = make('input'); input.type = 'radio'; input.name = name; input.value = String(seconds); input.checked = checked;
  label.append(input, make('span', '', timeWords[seconds]));
  return label;
}
$('ask-cancel')?.addEventListener('click', () => $('ask-dialog').close());
$('ask-dialog')?.addEventListener('close', () => { askAt = null; });
bind('ask-form', async () => {
  const at = askAt, seconds = Number($('ask-times').querySelector('input:checked')?.value), reason = oneLine($('ask-reason').value);
  if (!at) return;
  if (!requestTimes.includes(seconds)) { notice('Choose for how long.'); return; }
  if (!reasonOK(reason)) { notice('Say why in 3 to 200 characters, on one line.'); return; }
  try { await request('/api/requests', 'POST', { account: at.account, seconds: String(seconds), reason }); }
  catch (error) {
    const status = { 409: 'ask-waiting', 422: 'ask-alone', 429: 'ask-limit', 404: 'ask-gone', 403: 'ask-gone' }[error.status];
    throw status ? Object.assign(new Error('refused'), { status }) : error;
  }
  $('ask-dialog').close(); await loadAccess();
  notice(`Request sent: ${at.name} for ${timeWords[seconds]}. Connect shows on its card once it is approved.`);
});
async function withdrawAsk(row) {
  try { await request(`/api/requests/${row.request}/withdraw`, 'POST', {}); notice(`Withdrawn: your request for ${row.username}.`); }
  catch (error) { if (![404, 409].includes(error?.status)) throw error; notice('That request was answered or ended meanwhile.'); }
  await loadAccess();
}
// The accounts a person is on, checked whole; Your servers and Files read it.
async function accessRows() {
  const rows = await request('/api/access');
  if (!Array.isArray(rows) || rows.length > 4096 || !rows.every(accessRowOK) || new Set(rows.map(row => row.account)).size !== rows.length) throw new Error('invalid access');
  return rows;
}
// Your servers and Files follow access as it changes (ADR 0016): the list is
// asked for again every 30 seconds while the page is shown and no sheet is
// open, when its tab comes back, and just after an end set for one of its
// cards. Asking is not use, so a page left open keeps nobody signed in. A
// poll changes only the cards, says nothing when it fails, and stops once the
// sign-in has ended.
let accessTimer = 0;
const accessEvery = 30000;
function nextAccessPoll(rows) {
  clearTimeout(accessTimer);
  const ends = rows.filter(row => row.until).map(row => row.until * 1000 - Date.now() + 1500).filter(wait => wait > 0);
  accessTimer = setTimeout(pollAccess, Math.min(accessEvery, ...ends));
}
function pollAccess() {
  clearTimeout(accessTimer);
  if (!['access', 'files'].includes(route.name) || document.visibilityState !== 'visible' || document.body.dataset.stage !== 'ready') return;
  if (busy || document.querySelector('dialog[open]')) { accessTimer = setTimeout(pollAccess, accessEvery); return; }
  // polledRows has set the next poll already when this one failed.
  void (route.name === 'access' ? loadAccess() : loadDrives()).catch(() => {});
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') pollAccess(); });
// The list for a poll or a page: a failure says nothing new here, and the
// next poll is set all the same, unless the sign-in has ended.
async function polledRows() {
  try { return await accessRows(); }
  catch (error) { if (![401, 403].includes(error?.status)) accessTimer = setTimeout(pollAccess, accessEvery); throw error; }
}
async function loadAccess() {
  clearTimeout(accessTimer);
  const rows = await polledRows();
  if (route.name !== 'access') return;
  nextAccessPoll(rows);
  paintAccess(rows);
  showFind('access', new Set(rows.map(row => row.server)).size);
  if (!rows.length) {
    let start;
    if (role === 'admin') start = pageLink('/servers', 'Open Servers', 'button-link');
    $('access').append(emptyState('No servers yet', role === 'admin' ? 'Put yourself on a server’s account, on the Servers page, to connect from here.' : 'Your administrator gives you servers to use. They appear here, ready to open.', 'terminal', start));
  }
  $('access-foot').textContent = accessFoot[role] ?? '';
}
const accessFoot = {
  auditor: 'Auditors connect to no server. Servers shows who signs in where.',
};

// ── Files: the servers whose files a person may move (ADR 0011) ──────────
// Each is a folder in its server's colour, the server's tile on its front and
// an arrow for each way files may go. What it allows is also said in words
// under it: the picture never says it alone.
const driveRights = {
  download: [['download', 'Download files', true], ['off', 'Upload is off on this server', false]],
  both: [['download', 'Download files', true], ['upload', 'Upload, make folders, rename and delete', true]],
};
function driveArt(row) {
  const art = make('span', 'drive-art'); art.setAttribute('aria-hidden', 'true');
  const front = make('span', 'drive-front');
  if (row) {
    const tile = serverTile(row);
    // The folder takes the server's colour where that colour reads on it.
    const mark = tile.style.getPropertyValue('--mark');
    if (mark && !tile.dataset.tone) art.style.setProperty('--folder', mark);
    const flow = make('span', 'drive-flow');
    flow.append(glyph('download', 'drive-arrow drive-down'));
    if (row.files === 'both') flow.append(glyph('upload', 'drive-arrow drive-up'));
    front.append(tile, flow);
  }
  art.append(make('span', 'drive-back'), make('span', 'drive-sheet'), make('span', 'drive-sheet'), front);
  return art;
}
function driveCard(row) {
  const card = make('article', 'drive-card'); card.dataset.account = row.account; card.dataset.trust = row.trust; card.dataset.files = row.files;
  if (row.blocked) card.dataset.access = 'blocked';
  const head = make('div', 'drive-head'), titles = make('div', 'server-titles');
  titles.append(make('h3', 'server-name', row.name));
  if (systems[row.system]) titles.append(make('p', 'server-kind', systems[row.system].title));
  head.append(titles);
  if (row.blocked) { const state = make('span', 'trust-state pill', 'Blocked'); state.dataset.trust = 'blocked'; head.append(state); }
  else if (row.trust !== 'verified') { const state = make('span', 'trust-state pill', trustWords[row.trust]); state.dataset.trust = row.trust; head.append(state); }
  // Who opens which server's folders, as the line the page opens to.
  const where = make('p', 'server-screen drive-where'), tail = make('span', 'tail', ':~/'); tail.setAttribute('aria-hidden', 'true');
  where.append(make('span', 'who', row.username), make('span', 'at', '@'), make('span', 'where', row.name), tail);
  const rights = make('ul', 'drive-rights'); rights.setAttribute('aria-label', 'What you can do here');
  for (const [name, words, on] of driveRights[row.files]) {
    const item = make('li', on ? 'right-on' : 'right-off'); item.append(glyph(name, 'right-glyph'), make('span', '', words)); rights.append(item);
  }
  card.append(driveArt(row), head, where, rights);
  if (row.until && !row.blocked) card.append(untilChip(row.until));
  if (row.blocked) card.append(make('p', 'server-help', blockedHelp));
  else if (trustHelp[row.trust]) card.append(make('p', 'server-help', trustHelp[row.trust]));
  if (row.trust === 'verified' && !row.blocked) {
    const actions = make('div', 'server-actions');
    // Like a session, Files opens in its own tab.
    const open = make('a', 'connect drive-open'); open.href = `/remote/files/${row.account}`; open.target = '_blank'; open.rel = 'noopener';
    open.append(glyph('folder', 'button-glyph'), 'Open Files'); actions.append(open); card.append(actions);
  }
  return card;
}
async function loadDrives() {
  clearTimeout(accessTimer);
  const rows = (await polledRows()).filter(row => row.files);
  if (route.name !== 'files') return;
  nextAccessPoll(rows);
  $('drives').replaceChildren(...rows.map(driveCard));
  if (!rows.length) {
    const admin = role === 'admin';
    $('drives').append(emptyState('No servers for files yet',
      admin ? 'Turn on File transfer on a server’s page, under Settings. It then appears here for everyone on its accounts.' : 'When your administrator turns on file transfer for one of your servers, it appears here, ready to open.',
      'folder', admin ? pageLink('/servers', 'Open Servers', 'button-link') : undefined));
  }
}

// ── Servers, their accounts and the people on each ───────────────────────
// The Servers page and each server's own page read the same list.
// Administrators change it; auditors read it.
const sshPrintOK = value => typeof value === 'string' && /^SHA256:[A-Za-z0-9+/]{43}$/.test(value);
const fingerprintOK = value => typeof value === 'string' && (sshPrintOK(value) || /^SHA256:[a-f0-9]{64}$/.test(value));
// A key's line for the account's authorized_keys, as Keybash writes it.
const lineOK = value => typeof value === 'string' && value.length < 240 && /^restrict,pty ssh-ed25519 [A-Za-z0-9+/]+={0,2} keybash$/.test(value);
// The terms of people on an account (ADR 0016): each for someone listed, one
// each, in order, and with something set; an approved time (open) only for
// someone who needs approval (ADR 0019).
const termsOK = (terms, people, gated) => Array.isArray(terms) && terms.length <= people.length && terms.every((t, i) => typeof t === 'object' && t !== null &&
  Object.keys(t).every(key => ['person', 'blocked', 'until', 'open'].includes(key)) && people.includes(t.person) && termOK(t.blocked, t.until) &&
  (t.open === undefined || Number.isSafeInteger(t.open) && t.open > 0 && gated.includes(t.person)) &&
  (t.blocked || t.until || t.open) && (i === 0 || terms[i - 1].person < t.person));
// An account is on one or more servers (ADR 0018): each once, in ID order,
// with whether its key has opened a session there.
const placesOK = (places, kind) => Array.isArray(places) && places.length >= 1 && places.length <= 256 &&
  places.every((p, i) => typeof p === 'object' && p !== null && Object.keys(p).every(key => key === 'server' || key === 'used') && idOK(p.server) &&
    (p.used === undefined || p.used === true && kind === 'ssh-key') && (i === 0 || places[i - 1].server < p.server));
// Who on it needs approval and who answers (ADR 0019): IDs, each once, in
// order, within their limits; everyone who needs approval is on it.
const idListOK = (list, most) => Array.isArray(list) && list.length <= most && list.every((id, i) => idOK(id) && (i === 0 || list[i - 1] < id));
const accountOK = a => typeof a === 'object' && a !== null && idOK(a.id) && typeof a.username === 'string' && a.username.length >= 1 && a.username.length <= 128 &&
  Array.isArray(a.people) && a.people.length <= 256 && a.people.every(idOK) && idListOK(a.needs_approval, 256) && a.needs_approval.every(id => a.people.includes(id)) &&
  idListOK(a.approvers, 16) && requestTimes.includes(a.longest) && typeof a.windows === 'boolean' &&
  termsOK(a.terms, a.people, a.needs_approval) && idOK(a.set_by) && Number.isInteger(a.set) && placesOK(a.servers, a.kind) &&
  (a.next === undefined ? a.next_fingerprint === undefined : lineOK(a.next) && sshPrintOK(a.next_fingerprint) && a.next_fingerprint !== a.fingerprint) &&
  // A password account may have a key waiting to replace it (ADR 0018).
  (a.kind === 'ssh-key' ? lineOK(a.line) && sshPrintOK(a.fingerprint) : a.kind === 'password' && a.line === undefined && a.fingerprint === undefined);
// Each server names exactly the accounts whose servers name it, and a key,
// or one waiting, is on SSH servers alone.
function placedOK(servers, accounts) {
  const byId = new Map(servers.map(s => [s.id, s])), named = new Set(servers.flatMap(s => s.accounts.map(id => `${s.id}/${id}`)));
  let links = 0;
  for (const a of accounts) for (const p of a.servers) {
    const s = byId.get(p.server);
    if (!s || !named.has(`${s.id}/${a.id}`) || (a.kind === 'ssh-key' || a.next !== undefined) && s.protocol !== 'ssh') return false;
    links++;
  }
  return links === named.size;
}
const serverOK = s => idOK(s?.id) && typeof s.name === 'string' && s.name.length <= 160 && ['ssh', 'rdp'].includes(s.protocol) && typeof s.hostname === 'string' && /^[a-z0-9.:-]{1,253}$/.test(s.hostname) &&
  Number.isInteger(s.port) && s.port >= 1 && s.port <= 65535 && Array.isArray(s.addresses) && s.addresses.length >= 1 && s.addresses.length <= 16 && s.addresses.every(ip => typeof ip === 'string' && /^[a-f0-9:.]{1,45}$/.test(ip)) &&
  fingerprintOK(s.fingerprint) && (s.protocol === 'rdp' || sshPrintOK(s.fingerprint)) && typeof s.available === 'boolean' &&
  (s.certificate === undefined || ['current', 'soon', 'expired', 'changed'].includes(s.certificate)) && (s.expires === undefined || Number.isInteger(s.expires)) &&
  (s.unchecked === undefined || s.unchecked === true && s.protocol === 'rdp') && (s.system === undefined || Object.hasOwn(systems, s.system)) && filesOK(s.files, s.protocol) &&
  Array.isArray(s.accounts) && s.accounts.length <= 16 && s.accounts.every(idOK) && new Set(s.accounts).size === s.accounts.length &&
  (s.added_by === undefined || idOK(s.added_by)) && Number.isInteger(s.added) && (s.folder === undefined || idOK(s.folder));
const serversOK = data => Array.isArray(data?.networks) && data.networks.length <= 64 && data.networks.every(n => typeof n === 'string' && /^[a-f0-9:.]{2,45}\/[0-9]{1,3}$/.test(n)) && typeof data.adding === 'boolean' && typeof data.ssh === 'boolean' && typeof data.rdp === 'boolean' &&
  Array.isArray(data.servers) && data.servers.length <= 256 && data.servers.every(serverOK) && typeof data.names === 'object' && data.names !== null &&
  Object.entries(data.names).every(([id, name]) => idOK(id) && typeof name === 'string' && /^[a-z0-9._-]{1,64}$/.test(name)) &&
  foldersOK(data.folders) && data.servers.every(s => s.folder === undefined || data.folders.some(f => f.id === s.folder)) &&
  Array.isArray(data.accounts) && data.accounts.length <= 2048 && data.accounts.every(accountOK) && new Set(data.accounts.map(a => a.id)).size === data.accounts.length &&
  placedOK(data.servers, data.accounts);
// Folders (ADR 0017): at most 64, each an ID and a name of its own, in the
// order the gateway sorts them. A server names one of them, or none.
const folderNameOK = name => typeof name === 'string' && name.length >= 1 && name.length <= 240 && name.trim() === name;
const foldersOK = list => Array.isArray(list) && list.length <= 64 && new Set(list.map(f => f?.id)).size === list.length &&
  list.every(f => typeof f === 'object' && f !== null && Object.keys(f).every(key => key === 'id' || key === 'name') && idOK(f.id) && folderNameOK(f.name));
// What an administrator runs once on the server, as the account people sign in
// as. The line goes after a break of its own: a file whose last line has none,
// as an editor may leave it, would otherwise run the two lines together. The
// line itself is checked (lineOK) before it reaches either command.
// Each command first checks that it runs as that account, and writes nothing
// otherwise: run as someone else, the line would land in their file (as root,
// root's; on Windows, an administrator's goes in the file that opens every
// administrator account), and an account that does not exist could not be
// signed in as at all. A plain name alone is written into a command; any other
// name leaves the check out rather than quote it.
const plainName = who => /^[A-Za-z0-9._-]{1,64}$/.test(who);
const keyCommand = (line, who) => `${plainName(who) ? `[ "$(id -un)" = '${who}' ] || { echo 'Sign in as ${who}, then run this again.' >&2; false; } && ` : ''}mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf '\\n%s\\n' '${line}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
// The same in Windows PowerShell 5.1 and later. Windows OpenSSH reads an
// administrator's keys from one file that every administrator shares, and uses
// it only while Administrators and SYSTEM alone hold it and own it; anyone
// else's from their own profile. Writing the shared file takes an elevated
// PowerShell. Groups go by their SIDs, which hold in every language:
// S-1-5-32-544 Administrators, S-1-5-18 SYSTEM, S-1-16-12288 an elevated
// token. The empty value first is the break before the line. "} else {" stays
// on one line: pasted at a prompt, a closed if would run before an else on the
// next line.
const windowsKeyCommand = (line, who) => [
  `$line = '${line}'`,
  ...plainName(who) ? [`if ($env:USERNAME -ne '${who}') { throw 'Sign in as ${who}, then run this again.' }`] : [],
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
// The command an administrator runs on a Windows server: the fingerprint of the
// certificate Remote Desktop uses now. Fixed text, the same for every server.
const windowsCommand = `$t = (Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'").SSLCertificateSHA1Hash; $c = Get-ChildItem Cert:\\LocalMachine -Recurse | Where-Object Thumbprint -eq $t | Select-Object -First 1; 'SHA256:' + -join ([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData) | ForEach-Object { $_.ToString('x2') })`;
for (const id of ['server-command', 'identity-command', 'edit-command']) if ($(id)) $(id).textContent = windowsCommand;
// The line that command prints, as pasted: the spaces and breaks a terminal may
// add are dropped. Keybash, not the person, compares it with what the server
// shows, and the page is never told that value.
function pastedPrint(id) {
  const value = $(id).value.replace(/\s+/g, '');
  if (/^SHA256:[A-Fa-f0-9]{64}$/.test(value)) return `SHA256:${value.slice(7).toLowerCase()}`;
  throw Object.assign(new Error('print shape'), { status: 'print-shape' });
}
const needsChecking = server => server.certificate === 'changed' || server.certificate === 'expired';
// An administrator is told on every page: a mark on the rail and a line above
// the page. An alert says it too, once a channel is set up (ADR 0024).
function paintAttention(servers) {
  const needing = role === 'admin' ? servers.filter(needsChecking) : [];
  $('rail-attention').hidden = $('attention').hidden = !needing.length;
  if (!needing.length) return;
  const count = needing.length;
  $('rail-attention').textContent = String(count); $('rail-attention').setAttribute('aria-label', `${count} ${count === 1 ? 'server needs' : 'servers need'} checking`);
  $('attention-text').textContent = count > 1 ? `${count} servers need checking. Nobody can connect to them until you do.` :
    `${needing[0].name} ${needing[0].certificate === 'changed' ? 'shows a different certificate' : 'has a certificate that ended'}. Nobody can connect to it until you check it.`;
  $('attention-open').hidden = route.name === 'servers' || route.name === 'server';
}
// On the other pages the same check runs behind the page; failing it changes nothing there.
async function checkAttention() {
  try { const data = await request('/api/servers'); if (serversOK(data)) paintAttention(data.servers); } catch { /* the Servers page itself reports this */ }
}
let people = new Map(), names = new Map(), serverKinds = { ssh: true, rdp: false }, serverProtocol = 'ssh', serverList = [], folderList = [], accountList = [], networks = [], adding = false;
const nameOf = id => id === self ? `${names.get(id) ?? 'you'} (you)` : names.get(id) ?? 'someone since deleted';
// Everyone on this installation, as the People page lists them. Only an
// administrator reads it.
const roleWords = { user: 'User', approver: 'Approver', admin: 'Administrator', auditor: 'Auditor' };
const stateWords = { active: 'Active', setup: 'Setting up phone', invited: 'Invited', expired: 'Code expired', blocked: 'Blocked' };
async function loadPeople() {
  const data = await request('/api/users');
  if (!idOK(data?.self) || !Array.isArray(data.accounts) || data.accounts.length > 256) throw new Error('invalid users');
  for (const person of data.accounts) {
    if (!idOK(person.id) || typeof person.username !== 'string' || !/^[a-z0-9._-]{1,64}$/.test(person.username) || !Object.hasOwn(roleWords, person.role) || !Object.hasOwn(stateWords, person.state)) throw new Error('invalid person');
    // How many passkeys they have, and nothing else about them (ADR 0022).
    if (person.passkeys !== undefined && (!Number.isInteger(person.passkeys) || person.passkeys < 1 || person.passkeys > 10)) throw new Error('invalid person');
    // And whether they sign in with passkeys only, which needs two.
    if (person.passkeysOnly !== undefined && (person.passkeysOnly !== true || !(person.passkeys >= 2))) throw new Error('invalid person');
  }
  people = new Map(data.accounts.map(person => [person.id, person]));
  for (const person of data.accounts) names.set(person.id, person.username);
  return data;
}
async function loadServerList() {
  const data = await request('/api/servers');
  if (!serversOK(data)) throw new Error('invalid servers');
  names = new Map(Object.entries(data.names));
  serverKinds = { ssh: data.ssh, rdp: data.rdp }; networks = data.networks; adding = data.adding; serverList = data.servers; folderList = data.folders; accountList = data.accounts;
  // Each account comes once (ADR 0018). A server's page reads its accounts
  // whole, each with whether its key has opened a session on that server.
  const index = new Map(accountList.map(a => [a.id, a]));
  for (const server of serverList) server.accounts = server.accounts.map(id => ({ ...index.get(id), used: index.get(id).servers.some(p => p.server === server.id && p.used) }));
  // Only an administrator chooses people, so only they need the full list.
  if (role === 'admin') await loadPeople();
  paintAttention(data.servers);
  return data.servers;
}
const serverById = id => serverList.find(server => server.id === id);
const accountById = id => accountList.find(account => account.id === id);
// The servers an account is on, as listed now.
// The servers an account is on, in name order.
const placesOf = account => account.servers.map(p => serverById(p.server)).filter(Boolean).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
// Names in a sentence: “A”, “A and B”, “A, B and C”, “A, B and 3 more”.
const nameList = (list, shown = 3) => list.length <= shown ? list.join(', ').replace(/, ([^,]*)$/, ' and $1') : `${list.slice(0, shown - 1).join(', ')} and ${list.length - shown + 1} more`;
// The people who may be put on an account: everyone but auditors, you first.
const eligible = () => [...people.values()].filter(person => person.role !== 'auditor').sort((a, b) => (b.id === self) - (a.id === self) || a.username.localeCompare(b.username));
function accountsLine(server) {
  if (!server.accounts.length) return 'No accounts yet: nobody can connect.';
  const who = new Set(server.accounts.flatMap(a => a.people));
  const list = server.accounts.map(a => a.username).join(', ');
  return `${server.accounts.length === 1 ? 'Account' : `${server.accounts.length} accounts`}: ${list} · ${who.size ? `${who.size} ${who.size === 1 ? 'person signs in' : 'people sign in'}` : 'nobody on them yet'}`;
}
function stateOf(server) {
  const name = needsChecking(server) ? server.certificate : !server.available ? 'unreachable' : server.unchecked ? 'unchecked' : server.certificate === 'soon' ? 'soon' : 'ready';
  const pill = make('span', 'pill server-state', { changed: 'Identity changed', expired: 'Certificate ended', unreachable: 'Not reachable', unchecked: 'Not checked', soon: 'Ending soon', ready: 'Ready' }[name]); pill.dataset.state = name;
  return pill;
}
function serverNote(server) {
  // The state says the rest; docs/GUIDE.md says why.
  const said = {
    expired: `Ended on ${dayOf(server.expires ?? 0)}.`,
    soon: `Ends on ${dayOf(server.expires ?? 0)}; Windows renews it by itself.`,
  }[server.certificate] ?? (server.available || needsChecking(server) ? '' : 'Outside the networks Keybash may reach, or its identity cannot be used.');
  const unchecked = server.unchecked && !needsChecking(server) ? 'Not compared on the server’s own screen.' : '';
  return [said, unchecked].filter(Boolean).join(' ');
}
// What Find matches on a server: its name, address, accounts and folder
// (ADR 0017), whichever way the page lays it out.
const serverFind = server => [server.name, server.hostname, ...server.addresses, ...server.accounts.map(a => a.username), folderOf(server.folder)?.name ?? ''].join(' ').toLowerCase();
// The Servers page: one row per server, with what matters at a glance.
function serverRow(server) {
  const row = make('article', 'record server-row'); row.dataset.server = server.id;
  row.dataset.find = serverFind(server);
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  name.append(pageLink(`/servers/${server.id}`, server.name, 'record-link'));
  const where = server.addresses.length === 1 && server.addresses[0] === server.hostname ? '' : ` (${server.addresses.join(', ')})`;
  titles.append(name, make('p', 'record-meta', `${kindWords(server.protocol)} · ${hostPort(server.hostname, server.port)}${where}`));
  const accounts = make('p', 'server-access server-accounts', accountsLine(server)); accounts.dataset.empty = String(!server.accounts.length); titles.append(accounts);
  const actions = make('div', 'record-actions');
  row.append(serverTile(server), titles, stateOf(server), actions);
  const note = serverNote(server);
  if (note) row.append(make('p', 'server-help server-note', note));
  // What needs doing comes first, and looks like it.
  if (role === 'admin' && needsChecking(server)) buttonIn(actions, 'Check identity', '', () => { void run(() => openIdentity(server)); });
  actions.append(pageLink(`/servers/${server.id}`, role === 'admin' ? 'Edit' : 'View', 'button-link secondary'));
  return row;
}
// The Servers page as a list: a line per server, for many of them. The same
// servers, states and pages as the cards, in columns that line up from folder
// to folder; what a card says at length is on the server's page.
function serverLine(server) {
  const line = make('tr', 'server-line'); line.dataset.server = server.id; line.dataset.find = serverFind(server);
  const where = hostPort(server.hostname, server.port);
  const head = make('th', 'col-server'), name = make('span', 'line-name'), titles = make('span', 'line-titles'); head.scope = 'row';
  // On a phone the address and the state move under the name.
  const sub = make('span', 'line-sub'), quiet = stateOf(server); quiet.className = 'server-state line-state';
  sub.append(make('span', 'line-address', where), quiet);
  titles.append(pageLink(`/servers/${server.id}`, server.name, 'record-link line-link'), sub);
  name.append(serverTile(server), titles); head.append(name);
  const address = make('td', 'col-address', where);
  const names = server.accounts.map(a => a.username), accounts = make('td', 'col-accounts', names.length ? names.join(', ') : 'None yet');
  accounts.dataset.empty = String(!names.length);
  const state = make('td', 'col-state'), actions = make('td', 'col-actions');
  state.append(stateOf(server));
  actions.append(pageLink(`/servers/${server.id}`, role === 'admin' ? 'Edit' : 'View', 'button-link secondary'));
  line.append(head, address, make('td', 'col-kind', kindWords(server.protocol)), accounts, state, actions);
  return line;
}
function serverTable(servers) {
  const wrap = make('div', 'server-table-wrap'), table = make('table', 'server-table'), thead = make('thead'), tbody = make('tbody'), top = make('tr');
  for (const [column, word] of [['col-server', 'Server'], ['col-address', 'Address'], ['col-kind', 'Kind'], ['col-accounts', 'Accounts'], ['col-state', 'State'], ['col-actions', '']]) {
    const cell = make('th', column, word); cell.scope = 'col';
    if (!word) cell.append(make('span', 'visually-hidden', 'Actions'));
    top.append(cell);
  }
  thead.append(top); tbody.append(...servers.map(serverLine)); table.append(thead, tbody); wrap.append(table);
  return wrap;
}
async function loadServers() {
  const servers = await loadServerList();
  $('server-tools').hidden = !servers.length;
  $('add-server').hidden = !adding;
  const code = text => make('code', '', text);
  const option = code('upgrade.sh --target-networks=…');
  // Where servers may be is said when an address falls outside it; the page
  // speaks only when nothing can be added at all.
  $('server-networks').replaceChildren('This installation names no networks for servers, so none can be added. On the Keybash server, run ', option, ' (see Installation).');
  $('server-networks').hidden = role !== 'admin' || networks.length > 0;
  $('new-folder').hidden = role !== 'admin';
  paintServerList(servers);
  if (!servers.length && !folderList.length) $('servers').append(emptyState('No servers yet', role === 'admin' ? 'Add one, then the account people sign in as.' : 'An administrator adds servers here.', 'terminal'));
  showFind('server', servers.length);
  return servers;
}

// ── Folders: servers arranged on the pages (ADR 0017) ───────────────────
// A folder changes no target, account or access: only where a server shows.
// Each viewer's open and closed folders stay in their own browser.
const closedKey = 'keybash-closed-folders';
function closedFolders() {
  try {
    const kept = JSON.parse(localStorage.getItem(closedKey) ?? '[]');
    return new Set(Array.isArray(kept) ? kept.filter(key => typeof key === 'string' && key.length <= 300).slice(-300) : []);
  } catch { return new Set(); }
}
function setClosed(key, closed) {
  // The newest choice goes last, and the oldest are the ones let go.
  const kept = closedFolders();
  kept.delete(key);
  if (closed) kept.add(key);
  try { localStorage.setItem(closedKey, JSON.stringify([...kept].slice(-300))); } catch { /* this browser keeps nothing: every folder opens */ }
}
const serverCount = n => n === 0 ? 'empty' : n === 1 ? '1 server' : `${n} servers`;
let folderSeq = 0;
// A folder's section: a head that opens and closes it, its name and how many
// it holds, an administrator's actions, then its servers.
function folderSection(key, title, items, { grid = false, other = false, actions, empty, count = items.length } = {}) {
  const section = make('section', 'folder'); section.dataset.folder = key;
  if (other) section.dataset.other = '';
  const closed = closedFolders().has(key);
  const head = make('div', 'folder-head'), toggle = make('button', 'folder-toggle ghost'); toggle.type = 'button';
  const body = make('div', grid ? 'folder-body card-grid' : 'folder-body record-list'); body.id = `folder-body-${++folderSeq}`;
  toggle.setAttribute('aria-expanded', String(!closed)); toggle.setAttribute('aria-controls', body.id);
  toggle.append(glyph('chevron', 'folder-chevron'), glyph('folder', 'folder-glyph'), make('span', 'folder-name', title), make('span', 'folder-count', serverCount(count)));
  head.append(toggle);
  if (actions) head.append(actions);
  body.append(...items);
  if (!items.length && empty) { const note = make('p', 'hint folder-empty'); note.append(...[empty].flat()); body.append(note); }
  body.hidden = closed;
  toggle.addEventListener('click', () => {
    const open = toggle.getAttribute('aria-expanded') !== 'true';
    toggle.setAttribute('aria-expanded', String(open)); body.hidden = !open; setClosed(key, !open);
  });
  section.append(head, body);
  return section;
}
const folderOf = id => folderList.find(folder => folder.id === id);
// The Servers page: every folder in name order, the empty ones too, then the
// servers in none. With no folders at all it is the list it always was. Each
// group is cards, or one table in the list.
function paintServerList(servers) {
  const list = document.documentElement.dataset.servers === 'list';
  const shown = group => list ? group.length ? [serverTable(group)] : [] : group.map(serverRow);
  $('servers').dataset.view = list ? 'list' : 'cards';
  if (!folderList.length) { $('servers').replaceChildren(...shown(servers)); return; }
  const sections = folderList.map(folder => {
    let actions, empty = 'No servers here yet.';
    if (role === 'admin') {
      // A folder's own actions are Rename and Delete. A server goes into it
      // from Add server above the list, where its folder is chosen, or from
      // Add one here while the folder is empty.
      actions = make('div', 'folder-actions');
      for (const [word, icon, style, act] of [['Rename', 'rename', 'ghost', () => openFolder(folder)], ['Delete', 'remove', 'ghost destructive', () => askConfirm('folder', { id: folder.id, name: folder.name })]]) {
        const button = buttonIn(actions, '', style, act);
        button.append(glyph(icon, 'button-glyph'), make('span', '', word)); button.setAttribute('aria-label', `${word} ${folder.name}`);
      }
      const here = make('button', 'link-button', 'Add one here'); here.type = 'button'; here.setAttribute('aria-label', `Add one here, in ${folder.name}`);
      here.addEventListener('click', () => openAddServer(folder.id));
      empty = adding ? ['No servers here yet. ', here, ', or move one in from its page, under Settings.'] : 'No servers here yet. Move one in from its page, under Settings.';
    }
    const inside = servers.filter(server => server.folder === folder.id);
    return folderSection(`s:${folder.id}`, folder.name, shown(inside), { actions, empty, count: inside.length });
  });
  const others = servers.filter(server => !server.folder);
  if (others.length) sections.push(folderSection('s:', 'Other servers', shown(others), { other: true, count: others.length }));
  $('servers').replaceChildren(...sections);
}
// Your servers: the folders that hold the servers you reach, by name; the
// others after them. A person sees no folder of anyone else's servers.
function paintAccess(rows) {
  const names = [...new Set(rows.map(row => row.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  $('access').classList.toggle('card-grid', !names.length); $('access').classList.toggle('folder-list', names.length > 0);
  if (!names.length) { $('access').replaceChildren(...rows.map(accessCard)); return; }
  // A card is an account: a folder counts the servers its cards are on.
  const serversIn = list => new Set(list.map(row => row.server)).size;
  const sections = names.map(name => { const inside = rows.filter(row => row.folder === name); return folderSection(`a:${name}`, name, inside.map(accessCard), { grid: true, count: serversIn(inside) }); });
  const others = rows.filter(row => !row.folder);
  if (others.length) sections.push(folderSection('a:', 'Other servers', others.map(accessCard), { grid: true, other: true, count: serversIn(others) }));
  $('access').replaceChildren(...sections);
}
// Find: past six servers a field filters the page as you type, by server,
// account and folder. Nothing is sent: it reads what the page holds.
const findAfter = 6;
function showFind(prefix, count) {
  const row = $(`${prefix}-find-row`);
  if (!row) return;
  row.hidden = count <= findAfter;
  if (row.hidden) $(`${prefix}-find`).value = '';
  applyFind(prefix);
}
function applyFind(prefix) {
  const list = $({ server: 'servers', access: 'access', accounts: 'account-list' }[prefix]), input = $(`${prefix}-find`), none = $(`${prefix}-find-none`);
  if (!list || !input || !none) return;
  const query = input.value.trim().toLowerCase();
  let shown = 0;
  for (const item of list.querySelectorAll('[data-find]')) {
    const hit = !query || item.dataset.find.includes(query);
    item.hidden = !hit;
    if (hit) shown++;
  }
  const closed = closedFolders();
  for (const section of list.querySelectorAll('section.folder')) {
    const any = [...section.querySelectorAll('[data-find]')].some(item => !item.hidden);
    section.hidden = query !== '' && !any;
    // While finding, a folder with a match opens; an empty field puts each
    // back as its viewer left it. Its button says what shows.
    const open = query ? any : !closed.has(section.dataset.folder);
    section.querySelector('.folder-toggle').setAttribute('aria-expanded', String(open));
    section.querySelector('.folder-body').hidden = !open;
  }
  // A list's table shows only while a line in it does.
  for (const table of list.querySelectorAll('.server-table-wrap')) table.hidden = ![...table.querySelectorAll('[data-find]')].some(item => !item.hidden);
  none.hidden = !query || shown > 0;
}
$('server-find')?.addEventListener('input', () => applyFind('server'));
$('access-find')?.addEventListener('input', () => applyFind('access'));
$('accounts-find')?.addEventListener('input', () => applyFind('accounts'));
// New folder and Rename share one sheet; the name is the folders' own,
// ignoring case.
let folderEdit = null;
function openFolder(folder = null) {
  if (busy) return;
  folderEdit = folder; dialogNotice('');
  $('folder-title').textContent = folder ? `Rename ${folder.name}` : 'New folder';
  $('folder-submit').textContent = folder ? 'Rename' : 'Make folder';
  $('folder-name').value = folder?.name ?? '';
  $('folder-dialog').showModal(); $('folder-name').focus();
}
$('new-folder')?.addEventListener('click', () => openFolder());
$('folder-cancel')?.addEventListener('click', () => $('folder-dialog').close());
$('folder-dialog')?.addEventListener('close', () => { folderEdit = null; });
bind('folder-form', async () => {
  const name = oneLine($('folder-name').value), editing = folderEdit;
  if (!name) return;
  try {
    if (editing) await request(`/api/servers/folders/${editing.id}`, 'POST', { name });
    else await request('/api/servers/folders', 'POST', { name });
  } catch (error) {
    if (error?.status === 409) error.status = 'folder-taken';
    else if (error?.status === 400) error.status = 'folder-name';
    else if (error?.status === 403 && !editing && folderList.length >= 64) error.status = 'folder-full';
    throw error;
  }
  $('folder-dialog').close(); await loadServers();
  notice(editing ? `Renamed to ${name}.` : `Made the folder ${name}. Move servers into it from their pages, under Settings.`);
});
// A server's folder, from its own page: one of the folders, or none.
let folderMove = null;
function openFolderMove(server) {
  if (busy || !server) return;
  folderMove = { server: server.id, name: server.name, had: server.folder ?? '' }; dialogNotice('');
  $('folder-move-title').textContent = `Which folder for ${server.name}?`;
  const choices = $('folder-choices'); choices.replaceChildren(make('legend', 'visually-hidden', 'Folder'));
  for (const [id, title, hint] of [['', 'No folder', 'It shows under Other servers.'], ...folderList.map(folder => [folder.id, folder.name, ''])]) {
    const option = make('label', 'role-option'), input = document.createElement('input');
    input.type = 'radio'; input.name = 'folder-choice'; input.value = id; input.checked = id === folderMove.had;
    const text = make('span', 'role-text'); text.append(make('strong', '', title));
    if (hint) text.append(make('span', '', hint));
    option.append(input, text); choices.append(option);
  }
  if (!folderList.length) choices.append(make('p', 'hint', 'There are no folders yet. Make one on the Servers page, with New folder.'));
  $('folder-move-dialog').showModal();
}
$('server-folder')?.addEventListener('click', () => openFolderMove(shownServer));
$('folder-move-cancel')?.addEventListener('click', () => $('folder-move-dialog').close());
$('folder-move-dialog')?.addEventListener('close', () => { folderMove = null; });
bind('folder-move-form', async () => {
  const at = folderMove;
  if (!at) return;
  const chosen = document.querySelector('#folder-choices input:checked')?.value ?? '';
  if (chosen !== '' && !idOK(chosen)) return;
  const into = folderOf(chosen)?.name;
  await request(`/api/servers/${at.server}/folder`, 'POST', { folder: chosen });
  $('folder-move-dialog').close(); await refreshServer(at.server);
  notice(chosen ? `${at.name} is in ${into ?? 'its folder'} now.` : `${at.name} is in no folder now.`);
});

// ── One server's own page ────────────────────────────────────────────────
let shownServer = null;
function serverHead(server) {
  const card = make('article', 'record server-row server-detail'); card.dataset.server = server.id;
  const titles = make('div', 'record-titles');
  const where = server.addresses.length === 1 && server.addresses[0] === server.hostname ? '' : ` (${server.addresses.join(', ')})`;
  titles.append(make('h2', 'record-name', 'Server identity'), make('p', 'record-meta', `${kindWords(server.protocol)} · ${hostPort(server.hostname, server.port)}${where}`));
  const print = make('p', 'record-print'), code = make('code', 'fingerprint', server.fingerprint); code.title = 'Identity (fingerprint)'; print.append(code); titles.append(print);
  const facts = [server.certificate === 'current' ? `Certificate until ${dayOf(server.expires)}` : '', server.added_by ? `Added by ${nameOf(server.added_by)} on ${dayOf(server.added)}` : `From the server file, ${dayOf(server.added)}`];
  titles.append(make('p', 'server-access', facts.filter(Boolean).join(' · ')));
  const actions = make('div', 'record-actions');
  card.append(serverTile(server), titles, stateOf(server), actions);
  const note = serverNote(server);
  if (note) card.append(make('p', 'server-help server-note', note));
  if (role !== 'admin') return card;
  const check = () => { void run(() => openIdentity(server)); };
  if (needsChecking(server)) buttonIn(actions, 'Check identity', '', check);
  else if (server.available && server.unchecked) buttonIn(actions, 'Check now', '', check);
  else if (server.available) buttonIn(actions, 'Check identity', 'secondary', check);
  // Its name and where it is, in one sheet.
  buttonIn(actions, 'Edit', 'secondary', () => openEdit(server));
  return card;
}
// This server: its name and address, its picture and removing it, as on the
// Account page.
function paintSettings(server) {
  $('server-settings').hidden = !server || role !== 'admin';
  if ($('server-settings').hidden) return;
  $('server-name-now').textContent = `${server.name} · ${hostPort(server.hostname, server.port)}`;
  $('server-system-now').textContent = systems[server.system]?.title ?? 'Not chosen';
  $('server-system').textContent = systems[server.system] ? 'Change' : 'Choose';
  // File transfer is an SSH server's (ADR 0011).
  $('server-files-setting').hidden = server.protocol !== 'ssh';
  $('server-files-now').textContent = filesWords[server.files] ?? 'Off';
  // Its folder on the pages (ADR 0017).
  $('server-folder-now').textContent = folderOf(server.folder)?.name ?? 'None';
  $('server-folder').textContent = server.folder ? 'Change' : 'Choose';
}
$('server-edit')?.addEventListener('click', () => { if (shownServer) openEdit(shownServer); });
$('server-system')?.addEventListener('click', () => { if (shownServer) openSystemPicker(shownServer); });
let filesServer = null;
$('server-files')?.addEventListener('click', () => {
  if (busy || !shownServer || shownServer.protocol !== 'ssh') return;
  filesServer = shownServer; $('files-title').textContent = `File transfer on ${filesServer.name}`;
  for (const input of document.querySelectorAll('input[name=files-mode]')) input.checked = input.value === (filesServer.files ?? 'off');
  dialogNotice(''); $('files-dialog').showModal();
});
$('files-dialog')?.addEventListener('close', () => { filesServer = null; });
$('files-cancel')?.addEventListener('click', () => $('files-dialog').close());
bind('files-form', async () => {
  const server = filesServer, chosen = document.querySelector('input[name=files-mode]:checked')?.value;
  if (!server || !['off', 'download', 'both'].includes(chosen)) return;
  if (chosen !== (server.files ?? 'off')) await request(`/api/servers/${server.id}/files`, 'POST', { files: chosen });
  $('files-dialog').close(); await refreshServer(server.id);
  notice(chosen === 'off' ? `File transfer is off on ${server.name}.` : `${server.name} now allows ${chosen === 'both' ? 'uploads and downloads' : 'downloads only'} on its Files page.`);
});
$('server-remove')?.addEventListener('click', () => { if (shownServer) askConfirm('server', { id: shownServer.id, name: shownServer.name }); });
// ── Accounts across servers (ADR 0018) ──────────────────────────────────
// One editor, two doors: a server's page lists the accounts on it and opens
// each one's own page, where it is changed wherever it is.
const kindName = account => account.kind === 'password' ? 'Password' : 'Key';
// A key's state across its servers: set up on all, on some or on none, or a
// new key waiting for the switch. A password has none to show, unless a key
// waits to replace it.
function keyState(account) {
  if (account.kind !== 'ssh-key') return account.next ? ['next', 'Key waiting'] : null;
  const used = account.servers.filter(p => p.used).length, all = account.servers.length;
  if (account.next) return ['next', 'New key waiting'];
  if (used === all) return ['set', 'Set up'];
  return used ? ['some', `Set up on ${used} of ${all}`] : ['waiting', 'Not set up yet'];
}
function keyPill(account) {
  const state = keyState(account);
  if (!state) return make('span', 'account-state-none');
  const pill = make('span', 'pill account-state', state[1]); pill.dataset.state = state[0];
  return pill;
}
function kindTile(account, setUp = keyState(account)?.[0] === 'set') {
  const tile = make('span', 'record-icon'); tile.append(glyph(account.kind === 'password' ? 'password' : setUp ? 'ssh-key' : 'made', 'server-glyph'));
  return tile;
}
// Where an account is, in a few words: its server, the folder its servers
// make up, or how many.
function whereWords(account) {
  const servers = placesOf(account);
  if (servers.length === 1) return servers[0].name;
  const folder = servers[0]?.folder;
  if (folder && servers.every(s => s.folder === folder)) return `${servers.length} servers in ${folderOf(folder)?.name ?? 'one folder'}`;
  return `${servers.length} servers`;
}
const peopleWords = account => account.people.length
  ? `${account.people.length === 1 ? '1 person signs in' : `${account.people.length} people sign in`}: ${account.people.map(id => names.get(id) ?? '?').sort((a, b) => a.localeCompare(b)).join(', ')}`
  : 'Nobody signs in with it yet';
// The people on an account as chips. On its own page an administrator opens
// a name to block them there or set when their access ends (ADR 0016).
// The people on an account as chips. Under a heading of its own the label
// says only what a chip does; on a server's card it names them.
function peopleChips(account, open, headed = false) {
  const who = make('div', 'people-chips'), label = make('span', 'chips-label', headed ? '' : 'People');
  if (open && account.people.length) label.append(make('span', 'chips-hint', headed ? 'Choose a name to block them or set an end date.' : ' · choose a name to block them or set an end'));
  if (label.textContent) who.append(label);
  if (!account.people.length) who.append(make('span', 'chips-none', 'Nobody yet'));
  for (const id of [...account.people].sort((a, b) => nameOf(a).localeCompare(nameOf(b)))) {
    const term = termOf(account, id), gated = account.needs_approval.includes(id);
    const chip = make(open ? 'button' : 'span', 'person-chip'); chip.dataset.person = id;
    if (term.blocked) chip.dataset.term = 'blocked';
    else if (term.until) chip.dataset.term = term.until - Math.floor(Date.now() / 1000) < soon ? 'soon' : 'until';
    if (gated) chip.dataset.approval = approvedNow(term) ? 'approved' : 'needed';
    chip.append(make('span', 'chip-avatar', (names.get(id) ?? '?')[0]), make('span', 'chip-name', nameOf(id)));
    // Blocked says the most; then how someone who needs approval connects;
    // then the end of their access.
    if (term.blocked) chip.append(chipTerm(term));
    else if (gated) chip.append(chipApproval(term));
    else if (term.until) chip.append(chipTerm(term));
    if (open) { chip.type = 'button'; chip.title = 'Block, or set when their access ends'; chip.addEventListener('click', () => openTerm(account, id)); }
    who.append(chip);
  }
  return who;
}

// One account on a server's page: its name, how Keybash signs in as it, who
// may, and its state on this server. Edit opens its own page.
function accountCard(server, account) {
  const card = make('article', 'server-account'); card.dataset.account = account.id; card.dataset.kind = account.kind;
  const head = make('div', 'server-account-head');
  const titles = make('div', 'record-titles');
  titles.append(make('h3', 'record-name server-account-name', account.username));
  const others = account.servers.length - 1;
  titles.append(make('p', 'record-meta server-account-how', `${kindName(account)} kept by Keybash${others ? ` · also on ${others === 1 ? '1 other server' : `${others} other servers`}` : ''}`));
  head.append(kindTile(account, account.used), titles);
  if (account.kind === 'ssh-key' || account.next) {
    const state = account.next ? 'next' : account.used ? 'set' : 'waiting';
    const pill = make('span', 'pill account-state', { next: account.kind === 'ssh-key' ? 'New key waiting' : 'Key waiting', set: 'Set up', waiting: 'Not set up yet' }[state]); pill.dataset.state = state; head.append(pill);
  }
  card.append(head, peopleChips(account, false), make('p', 'server-account-set', `Set by ${nameOf(account.set_by)} on ${dayOf(account.set)}`));
  const actions = make('div', 'server-account-actions');
  // Its line still to put here is this page's own step, right after adding.
  if (role === 'admin' && account.kind === 'ssh-key' && !account.used && !account.next) buttonIn(actions, 'Put the key on the server', '', () => showKey(account, { places: [server] }));
  actions.append(pageLink(`/accounts/${account.id}`, role === 'admin' ? 'Edit' : 'View', 'button-link secondary'));
  if (role === 'admin') {
    const record = { id: account.id, name: `${account.username} on ${server.name}`, server: server.id };
    if (others) buttonIn(actions, 'Take off', 'ghost destructive', () => askConfirm('takeoff', record));
    else buttonIn(actions, 'Remove', 'ghost destructive', () => askConfirm('account', record));
  }
  card.append(actions);
  return card;
}
function paintServer(server) {
  shownServer = server ?? null;
  $('accounts').replaceChildren(); $('server-card').replaceChildren();
  $('add-account').hidden = !server || role !== 'admin'; paintSettings(server);
  if (!server) {
    $('heading').textContent = 'Server not found'; $('lead').textContent = 'It was removed, or the address is wrong.';
    return;
  }
  $('heading').textContent = server.name; document.title = `Keybash · ${server.name}`; $('topbar-page').textContent = server.name;
  $('lead').textContent = `${kindWords(server.protocol)}${systems[server.system] ? ` · ${systems[server.system].title}` : ''}`;
  $('server-card').append(serverHead(server));
  $('accounts').append(...server.accounts.map(account => accountCard(server, account)));
  if (!server.accounts.length) {
    let start;
    if (role === 'admin') { start = make('button', '', 'Add the first account'); start.type = 'button'; start.addEventListener('click', () => openAccountForm(server)); }
    $('accounts').append(emptyState('No accounts yet', role === 'admin' ? 'Add the account people sign in to this server as, and who may use it. Until then nobody can connect.' : 'Nobody can connect until an administrator adds an account.', 'key', start));
  }
}
async function loadServerPage(id) {
  await loadServerList();
  paintServer(serverById(id));
}
// After a change the page shows everything as it is now, and an open sheet
// follows it.
async function refreshPage() {
  if (route.name === 'servers') { await loadServers(); return; }
  if (route.name === 'requests') { await loadRequests(); return; }
  await loadServerList();
  if (route.name === 'server') paintServer(serverById(route.id));
  else if (route.name === 'accounts') paintAccounts();
  else if (route.name === 'serveraccount') paintAccountPage(accountById(route.id));
  else if (route.name === 'person') paintPerson(people.get(route.id));
}
async function refreshServer(id) {
  await refreshPage();
  return serverById(id);
}

// ── The Accounts page: every account, once ──────────────────────────────
function accountRow(account) {
  const row = make('article', 'record server-row account-row'); row.dataset.account = account.id;
  // What Find matches: its name, its servers and their folders, its people.
  row.dataset.find = [account.username, ...placesOf(account).flatMap(s => [s.name, folderOf(s.folder)?.name ?? '']), ...account.people.map(id => names.get(id) ?? '')].join(' ').toLowerCase();
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name account-row-name');
  name.append(pageLink(`/accounts/${account.id}`, account.username, 'record-link'));
  titles.append(name, make('p', 'record-meta', `${kindName(account)} kept by Keybash · ${whereWords(account)}`));
  const who = make('p', 'server-access server-accounts', peopleWords(account)); who.dataset.empty = String(!account.people.length); titles.append(who);
  if (account.needs_approval.length) name.append(requestTag(account));
  const actions = make('div', 'record-actions');
  actions.append(pageLink(`/accounts/${account.id}`, role === 'admin' ? 'Edit' : 'View', 'button-link secondary'));
  row.append(kindTile(account), titles, keyPill(account), actions);
  return row;
}
// Needs approval: someone on it does (ADR 0019).
function requestTag(account) {
  const tag = make('span', 'chip-term request-tag'); tag.append(glyph('ask', 'chip-glyph'), make('span', '', 'Needs approval'));
  tag.title = `${account.needs_approval.length === 1 ? '1 person needs' : `${account.needs_approval.length} people need`} approval for it`;
  return tag;
}
function paintAccounts() {
  $('account-list').replaceChildren(...accountList.map(accountRow));
  if (!accountList.length) {
    let start;
    if (role === 'admin' && serverList.length) { start = make('button', '', 'New account'); start.type = 'button'; start.addEventListener('click', () => openAccountForm()); }
    $('account-list').append(emptyState('No accounts yet', role !== 'admin' ? 'An administrator makes them, here or on a server’s page.' : serverList.length ?
      'An account is the name people sign in to servers as, with a key or password Keybash keeps. Make one here, or on a server’s page.' : 'Add a server first, on Servers. Then make the account people sign in to it as.', 'key', start));
  }
  showFind('accounts', accountList.length);
}
async function loadAccounts() {
  await loadServerList();
  $('new-account').hidden = role !== 'admin' || !serverList.length;
  paintAccounts();
}
$('new-account')?.addEventListener('click', () => openAccountForm());

// ── An account's own page ───────────────────────────────────────────────
let shownAccount = null;
// How Keybash signs in as it: the key, or the password, and what to do next.
function signInCard(account) {
  const card = make('article', 'record server-row server-detail signin-card'); card.dataset.kind = account.kind;
  const titles = make('div', 'record-titles');
  if (account.kind === 'ssh-key') {
    titles.append(make('h2', 'record-name', 'Key'), make('p', 'record-meta', 'Made and kept by Keybash. Nobody ever sees it, so nobody can take it along.'));
    const print = make('p', 'record-print'), code = make('code', 'fingerprint', account.fingerprint); code.title = 'The key’s fingerprint'; print.append(code); titles.append(print);
  } else titles.append(make('h2', 'record-name', 'Password'), make('p', 'record-meta', 'Typed once by an administrator, and never shown again.'));
  titles.append(make('p', 'server-access', `${account.kind === 'password' ? 'Set' : 'Made'} by ${nameOf(account.set_by)} on ${dayOf(account.set)}`));
  const actions = make('div', 'record-actions');
  card.append(kindTile(account), titles, keyPill(account), actions);
  if (role !== 'admin') return card;
  if (account.kind === 'ssh-key') {
    const waiting = placesOf(account).filter(s => !account.servers.some(p => p.server === s.id && p.used));
    if (account.next) buttonIn(actions, 'Switch to the new key', '', () => showKey(account));
    else {
      if (waiting.length) buttonIn(actions, waiting.length < account.servers.length ? `Put the key on ${waiting.length} more` : account.servers.length > 1 ? 'Put the key on its servers' : 'Put the key on the server', '', () => showKey(account, { places: waiting }));
      buttonIn(actions, 'Replace key', waiting.length ? 'ghost' : 'secondary', () => showKey(account, { view: 'replace' }));
    }
    buttonIn(actions, 'Use a password instead', 'ghost', () => openSecret(account, { instead: true }));
  } else if (account.next) {
    // A key waits to replace the password: switching to it is the step left.
    buttonIn(actions, 'Switch to the key', '', () => showKey(account));
    buttonIn(actions, 'Change password', 'ghost', () => openSecret(account));
  } else {
    buttonIn(actions, 'Change password', 'secondary', () => openSecret(account));
    // A key works on terminals alone, so only an account on nothing else may
    // change to one.
    if (account.servers.every(p => serverById(p.server)?.protocol === 'ssh')) buttonIn(actions, 'Use a key instead', 'ghost', () => showKey(account, { view: 'instead' }));
  }
  return card;
}
// Its state on one server: the server's own trouble first, then the key's.
function placeState(account, server) {
  if (account.kind === 'ssh-key' && server.available && !needsChecking(server) && !account.servers.some(p => p.server === server.id && p.used)) {
    const pill = make('span', 'pill server-state', 'Key not set up'); pill.dataset.state = 'waiting';
    return pill;
  }
  return stateOf(server);
}
function placeRow(account, server) {
  const row = make('article', 'record server-row place-row'); row.dataset.server = server.id;
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  name.append(pageLink(`/servers/${server.id}`, server.name, 'record-link'));
  const folder = folderOf(server.folder)?.name;
  titles.append(name, make('p', 'record-meta', `${kindWords(server.protocol)} · ${hostPort(server.hostname, server.port)}${folder ? ` · ${folder}` : ''}`));
  const actions = make('div', 'record-actions');
  row.append(serverTile(server), titles, placeState(account, server), actions);
  // Its last server goes with the account itself, below.
  if (role === 'admin' && account.servers.length > 1) buttonIn(actions, 'Take off', 'ghost destructive', () => askConfirm('takeoff', { id: account.id, name: `${account.username} on ${server.name}`, server: server.id }));
  return row;
}
function paintAccountPage(account) {
  shownAccount = account ?? null;
  for (const id of ['account-view-card', 'account-places', 'account-who']) $(id).replaceChildren();
  const admin = role === 'admin';
  $('account-add-servers').hidden = $('account-change-who').hidden = $('account-settings').hidden = !account || !admin;
  if (!account) { $('heading').textContent = 'Account not found'; $('lead').textContent = 'It was removed, or the address is wrong.'; return; }
  const servers = placesOf(account), many = servers.length > 1;
  $('heading').textContent = account.username; document.title = `Keybash · ${account.username}`; $('topbar-page').textContent = account.username;
  $('lead').textContent = `${kindName(account)} kept by Keybash · on ${many ? `${servers.length} servers` : servers[0]?.name ?? 'no server'}`;
  $('account-view-card').append(signInCard(account));
  $('account-places').append(...servers.map(server => placeRow(account, server)));
  const who = make('article', 'server-account who-card'); who.append(peopleChips(account, admin, true));
  if (many) who.append(make('p', 'server-account-set', `Each person here reaches all ${servers.length} servers.`));
  // Just me (ADR 0021) has nobody to approve: the rule shows only when one
  // is still set, so it can be lifted.
  if (account.needs_approval.length || !personal()) who.append(ruleStrip(account));
  $('account-who').append(who);
  $('account-change-who').textContent = account.people.length ? 'Change who' : 'Choose who';
  $('account-remove-hint').textContent = `Ends its sessions${many ? ` on all ${servers.length} servers` : ''} and ${account.kind === 'password' ? 'forgets its password' : 'destroys its key'}.`;
}
// Needs approval (ADR 0019): one rule per account, written as the sentence it
// means. Its words are the account's own settings: who on it needs approval,
// the longest time and who approves. An administrator changes each by its
// word; auditors read them.
const sortedNames = ids => [...ids].map(nameOf).sort((a, b) => a.localeCompare(b));
// Approvers in a sentence: any one of them answers.
const orList = (list, shown = 3) => list.length <= shown ? list.join(', ').replace(/, ([^,]*)$/, ' or $1') : `${list.slice(0, shown - 1).join(', ')} or ${list.length - shown + 1} more`;
const ruleOf = account => ({ account: account.id, username: account.username, people: sortedNames(account.needs_approval), servers: placesOf(account).map(s => s.name),
  longest: account.longest, approvers: sortedNames(account.approvers) });
// One word of a rule: a button that changes it, or the word alone. A blank
// one marks what is still to choose.
function ruleWord(text, act, label, blank = false) {
  const word = make(act ? 'button' : 'strong', blank ? 'rule-word rule-blank' : 'rule-word', text);
  if (act) { word.type = 'button'; word.setAttribute('aria-label', label); word.addEventListener('click', act); }
  return word;
}
function ruleSentence(rule, acts = {}) {
  const line = make('p', 'rule-sentence'), named = rule.username ?? 'the account';
  line.append(ruleWord(rule.people.length ? nameList(rule.people, 4) : 'Who?', acts.people, `Change who needs approval for ${named}`, !rule.people.length),
    rule.people.length > 1 ? ' need approval for ' : ' needs approval for ');
  line.append(rule.username && acts.link ? pageLink(`/accounts/${rule.account}`, rule.username, 'rule-word rule-link') : ruleWord(rule.username ?? 'which account?', null, '', !rule.username));
  if (rule.servers.length) line.append(` on ${nameList(rule.servers)}`);
  line.append(', for up to ', ruleWord(timeWords[rule.longest], acts.longest, `Change the longest request for ${named}`), ' each time, approved by ',
    ruleWord(rule.approvers.length ? orList(rule.approvers) : 'any approver', acts.approvers, `Change who approves requests for ${named}`), '.');
  return line;
}
// Delete rule lets everyone on it connect directly, so its sheet names them
// first.
const deleteRule = account => askConfirm('norule', { id: account.id, name: account.username, people: [...account.needs_approval], names: sortedNames(account.needs_approval) });
// A rule as a row on Requests, its account's name opening the account's page.
function ruleRow(account) {
  const row = make('article', 'record rule-row'); row.dataset.account = account.id;
  const mark = make('span', 'record-icon rule-icon'); mark.setAttribute('aria-hidden', 'true'); mark.append(glyph('ask', 'server-glyph'));
  const admin = role === 'admin', titles = make('div', 'record-titles'), actions = make('div', 'record-actions');
  titles.append(ruleSentence(ruleOf(account), admin ? { link: true, people: () => openRule(account), longest: () => openLongest(account), approvers: () => openLists(account) } : { link: true }));
  row.append(mark, titles);
  if (admin) { buttonIn(actions, 'Delete rule', 'ghost destructive', () => deleteRule(account)); row.append(actions); }
  return row;
}
// On an account's page the rule is one line at the foot of its People card,
// under the marks it explains: the mark, then its two settings, each a word
// an administrator changes in place. With no rule, the line says everyone
// connects directly, and offers one.
function ruleStrip(account) {
  const strip = make('div', 'rule-strip'), admin = role === 'admin', on = account.needs_approval.length > 0;
  strip.dataset.rule = on ? 'on' : 'off';
  const mark = make('span', 'rule-strip-mark'); mark.setAttribute('aria-hidden', 'true'); mark.append(glyph(on ? 'ask' : 'approve', 'rule-strip-glyph'));
  const text = make('p', 'rule-strip-text'), actions = make('div', 'rule-strip-actions');
  if (on) {
    const term = make('span', 'chip-term rule-strip-term'); term.dataset.term = 'approval'; term.append(glyph('ask', 'chip-glyph'), make('span', '', 'Needs approval'));
    const named = account.username, approvers = sortedNames(account.approvers);
    text.append(term, ' Those marked ask each time, for up to ',
      ruleWord(timeWords[account.longest], admin ? () => openLongest(account) : null, `Change the longest request for ${named}`), ', approved by ',
      ruleWord(approvers.length ? orList(approvers) : 'any approver', admin ? () => openLists(account) : null, `Change who approves requests for ${named}`), '.');
    if (admin) buttonIn(actions, 'Delete rule', 'ghost destructive', () => deleteRule(account));
  } else {
    text.append(make('strong', '', 'Everyone here connects directly.'));
    if (admin) {
      text.append(' Require approval when someone should connect only for a time, approved each time.');
      buttonIn(actions, 'Require approval', 'secondary', () => openRule(account));
    }
  }
  strip.append(mark, text);
  if (actions.childElementCount) strip.append(actions);
  return strip;
}
// A new rule, or the whole of one, on one sheet. The sentence at its top
// says what it will mean as the choices change; choosing an account starts
// from that account's rule as it is. The sheet keeps that rule as it showed
// it, so what is saved is what was changed on the sheet, and nothing another
// administrator changed meanwhile is taken back.
let ruleAt = null;
const tickedIn = id => [...document.querySelectorAll(`#${id} input:checked`)].map(input => input.value).filter(idOK);
// Who needs approval is chosen among the people on the account, the ones who
// connect directly too (ADR 0019). Ticking someone who connects directly asks
// first, since it stops their access when saved; Cancel leaves them as they
// are. Unticking someone lets them connect directly, which the sheet warns of.
// Someone not on the account is put on it first, on Who signs in.
const approverPeople = () => [...people.values()].filter(person => person.role === 'approver').sort((a, b) => a.username.localeCompare(b.username));
const membersOf = account => (account?.people ?? []).map(id => people.get(id) ?? { id, username: nameOf(id), role: '' }).sort((a, b) => a.username.localeCompare(b.username));
function openRule(account = null) {
  if (busy || role !== 'admin' || !accountList.length) return;
  ruleAt = { fixed: account?.id ?? '', confirmed: new Set(), shown: null }; dialogNotice(''); $('rule-form').reset();
  $('rule-title').textContent = !account ? 'New rule' : account.needs_approval.length ? `The rule for ${account.username}` : `Make a rule for ${account.username}`;
  const option = (value, text) => { const item = make('option', '', text); item.value = value; return item; };
  const sorted = [...accountList].sort((a, b) => a.username.localeCompare(b.username) || a.id.localeCompare(b.id));
  $('rule-account').replaceChildren(option('', 'Choose an account'), ...sorted.map(a => option(a.id, `${a.username} · ${nameList(placesOf(a).map(s => s.name))}${a.needs_approval.length ? ' · has a rule' : ''}`)));
  $('rule-account').value = account?.id ?? '';
  $('rule-account-field').hidden = Boolean(account);
  paintRuleChoices();
  $('rule-dialog').showModal();
  if (!account) $('rule-account').focus();
}
function paintRuleChoices() {
  const account = accountById($('rule-account').value), approvers = approverPeople(), members = membersOf(account);
  if (ruleAt) { ruleAt.confirmed = new Set(); ruleAt.shown = account ? structuredClone(account) : null; }
  peopleChoices($('rule-people'), 'Needs approval', new Set(account?.needs_approval ?? []), members);
  for (const label of $('rule-people').querySelectorAll('.role-option')) {
    const id = label.querySelector('input').value;
    label.querySelector('.role-text span').textContent = account?.needs_approval.includes(id) ? 'Needs approval now' : 'Connects directly now';
  }
  $('rule-people').hidden = !members.length;
  $('rule-people-hint').textContent = !account ? '' : members.length ? 'Only people on this account are listed. To add someone, put them on it first, with Change who on its page.' :
    'Nobody is on this account yet. Put people on it first, with Change who on its page, where you can choose Needs approval.';
  $('rule-times').replaceChildren(make('legend', '', 'For up to'), ...requestTimes.map(t => timeOption('rule-time', t, t === (account?.longest ?? 14400))));
  peopleChoices($('rule-approvers'), 'Approved by', new Set(account?.approvers ?? []), approvers);
  $('rule-approvers').hidden = !approvers.length;
  $('rule-approvers-hint').textContent = approvers.length ? 'Tick none and any approver answers. Administrators always can.' :
    'Nobody has the Approver role yet, so administrators answer. Give it on a person’s page, with Change role.';
  paintRulePreview();
}
function paintRulePreview() {
  const account = ruleAt?.shown, asking = tickedIn('rule-people'), longest = Number($('rule-times').querySelector('input:checked')?.value);
  $('rule-preview').replaceChildren(ruleSentence({ account: account?.id, username: account?.username, people: sortedNames(asking), servers: account ? placesOf(account).map(s => s.name) : [],
    longest: requestTimes.includes(longest) ? longest : 14400, approvers: sortedNames(tickedIn('rule-approvers')) }));
  const cards = account?.servers.length ?? 0, lifted = (account?.needs_approval ?? []).filter(id => !asking.includes(id));
  warnLifted($('rule-lift'), lifted, account);
  $('rule-effect').textContent = !account ? 'Choose an account, then who on it needs approval.' : !asking.length ? 'Tick who on it needs approval.' :
    `${asking.length === 1 ? `${nameOf(asking[0])} sees` : 'They see'} Ask for access on ${cards === 1 ? 'its card' : `its ${cards} cards`} in Your servers, and ${asking.length === 1 ? 'connects' : 'connect'} only for a time a request approved.`;
}
// The warning before someone who needs approval comes to connect directly:
// who, by name, and the way to keep them out instead.
function warnLifted(note, lifted, account) {
  note.hidden = !account || !lifted.length;
  if (note.hidden) return;
  const says = make('span', 'waits-text');
  says.append(make('strong', '', nameList(sortedNames(lifted), 4)), ` will connect to ${account.username} without asking. To keep ${lifted.length === 1 ? 'them' : 'them all'} out, take ${lifted.length === 1 ? 'them' : 'them'} off it instead.`);
  note.replaceChildren(glyph('alert', 'waits-glyph'), says);
}
// Making someone who connects directly need approval asks first (ADR 0019).
// On the rule's sheet Yes keeps the tick, and Save does it; Cancel, or
// closing the question, takes the tick back. On a person's sheet Yes does it.
let approvalAt = null;
function askApproval(input, account, person = input?.value, onYes = null) {
  const name = nameOf(person);
  approvalAt = { input, onYes };
  $('approval-title').textContent = `Make ${name} need approval?`;
  $('approval-hint').textContent = `${name} connects to ${account.username} directly now. ${input ? 'Saving stops' : 'This stops'} that at once and ends their open sessions through it. From then on they ask for access, and connect only for the time an approver allows.`;
  $('approval-confirm').textContent = input ? 'Yes, needs approval' : 'Require approval';
  $('approval-dialog').showModal();
}
// endApproval settles the question once: at the button pressed, at once, for
// the close event comes a task later; Escape settles it as Cancel.
function endApproval(kept) {
  const at = approvalAt; approvalAt = null;
  if (!at) return;
  if (at.input) { if (kept) ruleAt?.confirmed.add(at.input.value); else at.input.checked = false; }
  if (kept && at.onYes) at.onYes();
  if (ruleAt) paintRulePreview();
}
$('approval-confirm')?.addEventListener('click', () => { $('approval-dialog').close(); endApproval(true); });
$('approval-cancel')?.addEventListener('click', () => { $('approval-dialog').close(); endApproval(false); });
$('approval-dialog')?.addEventListener('close', () => endApproval(false));
$('rule-account')?.addEventListener('change', () => { dialogNotice(''); paintRuleChoices(); });
$('rule-form')?.addEventListener('change', event => {
  if (!ruleAt || event.target.id === 'rule-account') return;
  dialogNotice('');
  const account = ruleAt.shown, input = event.target;
  if (account && input.closest?.('#rule-people') && input.checked && !account.needs_approval.includes(input.value) && !ruleAt.confirmed.has(input.value)) askApproval(input, account);
  paintRulePreview();
});
$('rule-cancel')?.addEventListener('click', () => $('rule-dialog').close());
$('rule-dialog')?.addEventListener('close', () => { ruleAt = null; });
bind('rule-form', async () => {
  const at = ruleAt, account = at?.shown;
  if (!at) return;
  if (!account || account.id !== $('rule-account').value || at.fixed && account.id !== at.fixed) { notice('Choose an account.'); return; }
  const asking = new Set(tickedIn('rule-people')), approving = new Set(tickedIn('rule-approvers')), longest = Number($('rule-times').querySelector('input:checked')?.value);
  if (!asking.size && !account.needs_approval.length) { notice(account.people.length ? 'Tick at least one person who needs approval.' : 'Put people on this account first, on its page.'); return; }
  if (approving.size > 16) { notice('An account names at most 16 approvers.'); return; }
  if (!requestTimes.includes(longest)) { notice('Choose the longest time.'); return; }
  // The longest time and who answers go first, so nobody asks under half a
  // rule; then who comes to need approval; then who comes to connect
  // directly.
  const base = `/api/accounts/${account.id}`, sends = [];
  if (longest !== account.longest) sends.push([`${base}/longest`, { seconds: String(longest) }]);
  for (const id of approving) if (!account.approvers.includes(id)) sends.push([`${base}/approver-grant`, { person: id }]);
  for (const id of account.approvers) if (!approving.has(id)) sends.push([`${base}/approver-revoke`, { person: id }]);
  for (const id of asking) if (!account.needs_approval.includes(id)) sends.push([`${base}/approval-require`, { person: id }]);
  for (const id of account.needs_approval) if (!asking.has(id)) sends.push([`${base}/approval-lift`, { person: id }]);
  for (const [path, body] of sends) await request(path, 'POST', body);
  $('rule-dialog').close(); await refreshPage();
  notice(`Saved the rule for ${account.username}.`);
});
$('new-rule')?.addEventListener('click', () => openRule());
// Ticking who answers. Each change sent alone, as for the people on it: one
// factor, then each is recorded.
let listsAt = null;
function openLists(account) {
  if (busy || role !== 'admin') return;
  listsAt = { account: account.id, had: [...account.approvers], name: account.username }; dialogNotice('');
  $('lists-title').textContent = `Who approves requests for ${account.username}?`;
  $('lists-lead').textContent = 'Only the approvers ticked, and administrators, answer its requests. With none ticked, every approver can. At most 16.';
  const choices = approverPeople();
  peopleChoices($('lists-choices'), 'Approvers', new Set(account.approvers), choices);
  $('lists-choices').hidden = !choices.length; $('lists-none').hidden = choices.length > 0;
  $('lists-none').textContent = 'Nobody has the Approver role yet. Give it on a person’s page, with Change role.';
  $('lists-dialog').showModal();
}
$('lists-cancel')?.addEventListener('click', () => $('lists-dialog').close());
$('lists-dialog')?.addEventListener('close', () => { listsAt = null; });
bind('lists-form', async () => {
  const at = listsAt;
  if (!at) return;
  const chosen = new Set([...document.querySelectorAll('#lists-choices input:checked')].map(input => input.value).filter(idOK));
  if (chosen.size > 16) { notice('An account names at most 16 approvers.'); return; }
  const base = `/api/accounts/${at.account}/approver`;
  const sends = [...[...chosen].filter(id => !at.had.includes(id)).map(id => [`${base}-grant`, id]), ...at.had.filter(id => !chosen.has(id)).map(id => [`${base}-revoke`, id])];
  for (const [path, person] of sends) await request(path, 'POST', { person });
  $('lists-dialog').close(); await refreshPage();
  notice(`Saved who answers requests for ${at.name}.`);
});
let longestAt = null;
function openLongest(account) {
  if (busy || role !== 'admin') return;
  longestAt = { account: account.id, name: account.username, was: account.longest }; dialogNotice('');
  $('longest-title').textContent = `Longest time for ${account.username}`;
  $('longest-choices').replaceChildren(make('legend', 'visually-hidden', 'Longest time'), ...requestTimes.map(t => timeOption('longest-time', t, t === account.longest)));
  $('longest-dialog').showModal();
}
$('longest-cancel')?.addEventListener('click', () => $('longest-dialog').close());
$('longest-dialog')?.addEventListener('close', () => { longestAt = null; });
bind('longest-form', async () => {
  const at = longestAt, seconds = Number($('longest-choices').querySelector('input:checked')?.value);
  if (!at || !requestTimes.includes(seconds)) return;
  if (seconds !== at.was) await request(`/api/accounts/${at.account}/longest`, 'POST', { seconds: String(seconds) });
  $('longest-dialog').close(); await refreshPage();
  notice(`A request for ${at.name} asks for at most ${timeWords[seconds]} now.`);
});
async function loadAccountPage(id) {
  await loadServerList();
  paintAccountPage(accountById(id));
}
$('account-change-who')?.addEventListener('click', () => { if (shownAccount) openPeople(shownAccount); });
$('account-add-servers')?.addEventListener('click', () => { if (shownAccount) openPlace(shownAccount); });
$('account-remove')?.addEventListener('click', () => { if (shownAccount) askConfirm('wholeaccount', { id: shownAccount.id, name: shownAccount.username }); });

// ── Choosing servers for an account ─────────────────────────────────────
// Every server, by folder, each saying why it cannot take this account if it
// cannot. A folder's tick takes all of its servers that can.
function pickWhy(server, kind, username, account) {
  if (account?.servers.some(p => p.server === server.id)) return 'On it already';
  if (kind === 'ssh-key' && server.protocol !== 'ssh') return 'A desktop takes a password, not a key';
  if (account?.next && server.protocol !== 'ssh') return 'A desktop cannot take its waiting key';
  if (account?.windows === false && server.protocol !== 'ssh') return 'No desktop opens under its name';
  const named = username && server.accounts.find(a => a.username.toLowerCase() === username.toLowerCase());
  if (named) return `Has an account named ${named.username}`;
  if (server.accounts.length >= 16) return 'Holds 16 accounts, the most';
  return '';
}
function paintPicker(box, { kind, username = '', account = null }) {
  const was = new Set([...box.querySelectorAll('input[data-server]:checked')].map(input => input.value));
  const option = server => {
    const why = pickWhy(server, kind, username, account);
    const label = make('label', 'pick-server'), input = make('input'); input.type = 'checkbox'; input.value = server.id; input.dataset.server = '';
    input.disabled = Boolean(why); input.checked = why === 'On it already' || !why && was.has(server.id);
    const text = make('span', 'pick-text'); text.append(make('strong', '', server.name), make('span', '', why || `${kindWords(server.protocol)} · ${hostPort(server.hostname, server.port)}`));
    if (why) label.dataset.why = '';
    label.append(input, serverTile(server), text);
    return label;
  };
  const list = make('div', 'pick-list'), others = serverList.filter(server => !server.folder);
  const groups = folderList.map(folder => [folder.name, serverList.filter(server => server.folder === folder.id)]).filter(([, servers]) => servers.length);
  if (!groups.length) list.append(...others.map(option));
  else for (const [title, servers] of [...groups, ...others.length ? [['Other servers', others]] : []]) {
    const group = make('div', 'pick-group'), head = make('label', 'pick-folder'), all = make('input'); all.type = 'checkbox'; all.dataset.folder = '';
    head.append(all, glyph('folder', 'pick-folder-glyph'), make('span', 'pick-folder-name', title), make('span', 'pick-count', serverCount(servers.length)));
    group.append(head, ...servers.map(option)); list.append(group);
  }
  box.replaceChildren(make('legend', '', 'Servers'), list);
  syncPicker(box);
}
function syncPicker(box) {
  for (const group of box.querySelectorAll('.pick-group')) {
    const all = group.querySelector('input[data-folder]'), open = [...group.querySelectorAll('input[data-server]:not(:disabled)')], on = open.filter(input => input.checked).length;
    all.disabled = !open.length; all.checked = open.length > 0 && on === open.length; all.indeterminate = on > 0 && on < open.length;
  }
}
for (const id of ['account-servers', 'place-servers']) $(id)?.addEventListener('change', event => {
  const all = event.target.closest?.('input[data-folder]');
  if (all) for (const input of all.closest('.pick-group').querySelectorAll('input[data-server]:not(:disabled)')) input.checked = all.checked;
  syncPicker($(id));
});
const picked = box => [...box.querySelectorAll('input[data-server]:checked:not(:disabled)')].map(input => input.value).filter(idOK);
// Putting an account on more servers. A password account's password is typed
// again, and Keybash only compares it (ADR 0018).
async function putOn(account, servers, proof) {
  try { await request(`/api/accounts/${account.id}/servers`, 'POST', { servers: servers.join(','), secret: proof }); }
  catch (error) {
    const status = { 422: 'proof-wrong', 429: 'proof-limit', 409: 'account-taken-on', 403: 'account-full', 406: 'windows-name' }[error.status];
    throw status ? Object.assign(new Error('refused'), { status }) : error;
  }
}
let placeAccount = null;
function openPlace(account) {
  if (busy || role !== 'admin') return;
  placeAccount = account.id; dialogNotice(''); $('place-form').reset();
  $('place-title').textContent = `Put ${account.username} on more servers`;
  $('place-lead').textContent = account.people.length ? `Everyone on it reaches the servers you add: ${account.people.map(id => names.get(id) ?? '?').sort((a, b) => a.localeCompare(b)).join(', ')}.` :
    'Nobody is on it yet. Whoever you put on it later reaches every server it is on.';
  $('place-proof-field').hidden = account.kind !== 'password'; $('place-proof').required = account.kind === 'password';
  paintPicker($('place-servers'), { kind: account.kind, username: account.username, account });
  $('place-dialog').showModal();
}
$('place-cancel')?.addEventListener('click', () => $('place-dialog').close());
$('place-dialog')?.addEventListener('close', () => { placeAccount = null; $('place-proof').value = ''; });
bind('place-form', async () => {
  const account = accountById(placeAccount), servers = picked($('place-servers')), proof = account?.kind === 'password' ? $('place-proof').value : '';
  $('place-proof').value = '';
  if (!account) return;
  if (!servers.length) { notice(errorMessage({ status: 'pick-none' })); return; }
  await putOn(account, servers, proof);
  $('place-dialog').close(); await refreshPage();
  const now = accountById(account.id), added = servers.map(serverById).filter(Boolean);
  if (now?.kind === 'ssh-key') { showKey(now, { fresh: true, places: added }); return; }
  notice(`${account.username} is on ${added.length === 1 ? added[0].name : `${added.length} more servers`} now. Everyone on it can connect there.`);
});

// ── Adding an account: a new one, or one you have ───────────────────────
// From a server's page it starts there (and one you have can go on it);
// from the Accounts page, on the servers chosen.
let accountServer = null, accountKind = 'ssh-key', accountDoor = 'new';
function chooseAccountKind(kind) {
  accountKind = kind;
  document.querySelectorAll('#account-kind .segment').forEach(segment => segment.setAttribute('aria-pressed', String(segment.dataset.kind === kind)));
  $('account-secret-field').hidden = kind !== 'password'; $('account-secret').required = kind === 'password'; $('account-secret').value = '';
  $('account-own-key').hidden = kind !== 'ssh-key'; $('account-own-key').open = false;
  const where = accountServer ? 'the server' : 'the servers';
  $('account-kind-hint').textContent = kind === 'ssh-key' ? `Keybash makes a key for this account and keeps it; you put its line on ${where} once. Nobody ever sees the key, so nobody can take it along.` :
    `${accountServer?.protocol === 'rdp' ? 'A desktop signs in with a password. ' : ''}Typed once here and never shown again. Anyone who already knows it can still sign in without Keybash: when one of them leaves, change it on ${where}, then here.`;
  if (!accountServer) paintPicker($('account-servers'), { kind, username: $('account-user').value.trim() });
  paintAccountSubmit();
}
document.querySelectorAll('#account-kind .segment').forEach(segment => segment.addEventListener('click', () => { if (!busy) chooseAccountKind(segment.dataset.kind); }));
$('account-user')?.addEventListener('input', () => { if (!accountServer && $('account-dialog').open) paintPicker($('account-servers'), { kind: accountKind, username: $('account-user').value.trim() }); });
function paintAccountSubmit() {
  const chosen = accountById($('account-choices').querySelector('input:checked')?.value);
  $('account-submit').textContent = accountDoor === 'have' ? 'Put it on' : accountKind === 'ssh-key' ? 'Make the key' : 'Save the password';
  $('account-proof-field').hidden = accountDoor !== 'have' || chosen?.kind !== 'password';
  $('account-proof').required = !$('account-proof-field').hidden;
}
// One you have: the accounts on other servers, each saying why it cannot go
// on this one if it cannot.
function paintChoices(server) {
  const candidates = accountList.filter(account => !account.servers.some(p => p.server === server.id));
  const choices = candidates.map(account => {
    const why = pickWhy(server, account.kind, account.username, account);
    const label = make('label', 'role-option'), input = make('input'); input.type = 'radio'; input.name = 'account-choice'; input.value = account.id; input.disabled = Boolean(why);
    const text = make('span', 'role-text'); text.append(make('strong', '', account.username), make('span', '', why ? `${why === 'A desktop takes a password, not a key' ? why : `${server.name}: ${why.toLowerCase()}`}` : `${kindName(account)} · on ${whereWords(account)}`));
    label.append(input, text); return label;
  });
  const first = choices.find(label => !label.querySelector('input').disabled);
  if (first) first.querySelector('input').checked = true;
  $('account-choices').replaceChildren(make('legend', '', 'Accounts on other servers'), ...choices);
  return candidates.length;
}
$('account-choices')?.addEventListener('change', () => { $('account-proof').value = ''; paintAccountSubmit(); });
function chooseDoor(door) {
  accountDoor = door;
  document.querySelectorAll('#account-door .segment').forEach(segment => segment.setAttribute('aria-pressed', String(segment.dataset.door === door)));
  $('account-new').hidden = door !== 'new'; $('account-have').hidden = door !== 'have';
  $('account-user').required = door === 'new'; $('account-secret').required = door === 'new' && accountKind === 'password';
  paintAccountSubmit();
}
document.querySelectorAll('#account-door .segment').forEach(segment => segment.addEventListener('click', () => { if (!busy) chooseDoor(segment.dataset.door); }));
// People as ticks: everyone who may be put on an account, you first, or the
// list given.
// held names who may not be ticked here, with why; someone ticked already
// may still be unticked.
function peopleChoices(container, legend, chosen, list = eligible(), held = new Map()) {
  const choices = list.map(person => {
    const label = make('label', 'role-option'), input = make('input'); input.type = 'checkbox'; input.value = person.id; input.checked = chosen.has(person.id);
    const why = chosen.has(person.id) ? '' : held.get(person.id) ?? '';
    input.disabled = Boolean(why);
    const text = make('span', 'role-text'); text.append(make('strong', '', person.id === self ? `${person.username} (you)` : person.username), make('span', '', why || roleWords[person.role]));
    label.append(input, text); return label;
  });
  container.replaceChildren(make('legend', '', legend), ...choices);
}
function openAccountForm(server = null, added = '') {
  if (busy || role !== 'admin') return;
  accountServer = server; dialogNotice(''); $('account-form').reset();
  if (server) {
    $('account-title').textContent = `Add an account on ${server.name}`;
    // Straight after adding, the first line says once what happened, then
    // what comes next.
    $('account-lead').textContent = added ? `${added} Now the account people sign in as: until it has one, nobody can connect.` :
      'Each account is one way in. People ticked here sign in as it, and never see its key or password.';
    $('account-user-hint').textContent = `The name you type to sign in on ${server.name}, for example ${server.protocol === 'rdp' ? 'Administrator, or CORP\\ali for a domain\u2019s account' : 'root or deploy'}. It must already exist there.`;
    $('account-door').hidden = !paintChoices(server);
  } else {
    $('account-title').textContent = 'New account';
    $('account-lead').textContent = 'One name and one key or password, on the servers you choose. Everyone ticked below reaches all of them.';
    $('account-user-hint').textContent = 'The name you type to sign in on those servers, for example root, deploy or Administrator. It must already exist on each.';
    $('account-door').hidden = true;
  }
  $('account-servers').hidden = Boolean(server); $('account-servers').replaceChildren();
  // A key goes on SSH servers alone; with none, only a password is left.
  const keys = server ? server.protocol === 'ssh' : serverList.some(s => s.protocol === 'ssh');
  $('account-kind').hidden = !keys;
  // Someone alone here is ticked already: there is nobody else to choose.
  // Just me (ADR 0021) says so in a line in place of the list.
  const others = eligible(), alone = personal() && others.length === 1 && others[0].id === self;
  peopleChoices($('account-people'), 'People', new Set(others.length === 1 ? [others[0].id] : []));
  $('account-people').hidden = alone; $('account-just-me').hidden = !alone;
  chooseAccountKind(keys ? 'ssh-key' : 'password'); chooseDoor('new');
  $('account-dialog').showModal(); $('account-user').focus();
}
$('add-account')?.addEventListener('click', () => { if (shownServer) openAccountForm(shownServer); });
$('account-cancel')?.addEventListener('click', () => $('account-dialog').close());
$('account-dialog')?.addEventListener('close', () => { accountServer = null; $('account-secret').value = ''; $('account-proof').value = ''; });
bind('account-form', async () => {
  const server = accountServer;
  if (accountDoor === 'have' && server) {
    const account = accountById($('account-choices').querySelector('input:checked:not(:disabled)')?.value), proof = account?.kind === 'password' ? $('account-proof').value : '';
    $('account-proof').value = '';
    if (!account) return;
    await putOn(account, [server.id], proof);
    $('account-dialog').close(); await refreshPage();
    const now = accountById(account.id);
    if (now?.kind === 'ssh-key') { showKey(now, { fresh: true, places: [serverById(server.id)].filter(Boolean) }); return; }
    notice(`${account.username} is on ${server.name} now. Everyone on it can connect there.`);
    return;
  }
  const kind = accountKind, username = $('account-user').value.trim(), secret = kind === 'password' ? $('account-secret').value : '';
  const chosen = [...document.querySelectorAll('#account-people input:checked')].map(input => input.value).filter(idOK);
  const servers = server ? [server.id] : picked($('account-servers'));
  if (!servers.length) { notice(errorMessage({ status: 'pick-none' })); return; }
  $('account-secret').value = '';
  const listed = chosen.join(',');
  let made;
  try {
    made = await request(server ? `/api/servers/${server.id}/accounts` : '/api/accounts', 'POST',
      server ? { kind, username, secret, people: listed } : { kind, username, secret, people: listed, servers: servers.join(',') });
  } catch (error) {
    const status = { 409: server ? 'account-taken' : 'account-taken-on', 403: 'account-full', 406: 'windows-name' }[error.status];
    throw status ? Object.assign(new Error('refused'), { status }) : error;
  }
  if (!idOK(made?.id)) throw new Error('invalid account');
  $('account-dialog').close();
  // From the Accounts page, the new account's own page comes next.
  if (server) await refreshPage(); else await go(`/accounts/${made.id}`);
  const account = accountById(made.id), where = server ? server.name : servers.length === 1 ? serverById(servers[0])?.name ?? 'its server' : `${servers.length} servers`;
  if (account?.kind === 'ssh-key') { showKey(account, { fresh: true }); return; }
  notice(chosen.length ? `${username} on ${where} is ready: the people you ticked can connect now.` : `${username} on ${where} is saved. Choose who signs in with it.`);
});

// ── A key's line, and replacing the key ──────────────────────────────────
// One key for every server the account is on (ADR 0018): the sheet shows its
// line for the servers named, or for all of them. A password account on
// terminals alone changes to a key through it too: the key waits beside the
// password until the switch.
let keyAccount = null, keyShown = null;
function showKey(account, { fresh = false, places = null, view = null } = {}) {
  const fromPassword = account.kind === 'password';
  if (role !== 'admin' || fromPassword && !account.next && view !== 'instead') return;
  const servers = places ?? placesOf(account), one = servers.length === 1 ? servers[0] : null;
  // The steps follow what the servers run, as their cards say; a choice made
  // in the sheet holds while it stays open on the same account (closing it
  // forgets the account).
  const again = keyAccount?.account === account.id;
  keyAccount = { account: account.id, windows: again ? keyAccount.windows : servers.length > 0 && servers.every(s => s.system === 'windows') };
  keyShown = { account, servers }; dialogNotice('');
  const usedAll = servers.every(s => account.servers.some(p => p.server === s.id && p.used));
  view = account.next ? 'next' : view ?? (usedAll ? 'replace' : 'put');
  const who = account.username, where = one ? one.name : `its ${servers.length} servers`;
  $('key-dialog').dataset.view = view;
  $('key-title').textContent = { put: `${fresh ? 'Now put' : 'Put'} the key on ${where}`, replace: `Replace the key for ${who}?`, instead: `Use a key for ${who} instead?`,
    next: `Switch ${who} to the ${fromPassword ? 'key' : 'new key'}` }[view];
  const all = account.servers.length;
  $('key-lead').textContent = {
    put: one ? `Until its line is there, nobody can sign in as ${who}.` : `Until its line is on ${nameList(servers.map(s => s.name))}, nobody can sign in as ${who} there.`,
    replace: `Keybash makes a new key${all > 1 ? ` for all ${all} servers` : ''}. The current one keeps working until you switch, so nobody is cut off. Do this for a fresh key, or if its line came off a server.`,
    instead: `Keybash makes a key${all > 1 ? ` for all ${all} servers` : ''}. The password keeps working until you switch, so nobody is cut off. Then Keybash forgets the password.`,
    next: `The ${fromPassword ? 'password' : 'current key'} keeps working until you switch${all > 1 ? `, and the switch moves all ${all} servers at once` : ''}.`,
  }[view];
  $('key-steps').hidden = $('key-system').hidden = view === 'replace' || view === 'instead';
  $('key-step-run').textContent = view === 'next' ? `Add the ${fromPassword ? 'key' : 'new key'}’s line, once:` : 'Run this once:';
  paintKeySystem();
  $('key-step-end').textContent = view === 'next' && fromPassword ? 'Then use the key. Keybash forgets the password.' :
    view === 'next' ? `Then use the new key. Keybash destroys the old one, and its line can come off ${all > 1 ? 'the servers' : 'the server'}.` :
    `Connect once from Your servers. ${all === 1 ? 'This account then shows Set up.' : one ? `The account then shows Set up on ${one.name}.` : 'The account then shows Set up on each.'}`;
  $('key-keep').hidden = $('key-switch').hidden = view !== 'next'; $('key-make').hidden = view !== 'replace' && view !== 'instead';
  $('key-keep').textContent = fromPassword ? 'Keep the password' : 'Discard the new key';
  $('key-make').textContent = view === 'instead' ? 'Make the key' : 'Make the new key';
  $('key-switch').textContent = fromPassword ? 'Use the key' : 'Use the new key';
  $('key-close').textContent = { put: 'Done', replace: 'Cancel', instead: 'Cancel', next: 'Later' }[view]; $('key-close').className = view === 'put' ? '' : 'secondary';
  if (!$('key-dialog').open) $('key-dialog').showModal();
  $('key-close').focus();
}
// Where the line goes and how: a terminal's shell, or Windows PowerShell.
function paintKeySystem() {
  const { account, servers } = keyShown, who = account.username, windows = keyAccount.windows, view = $('key-dialog').dataset.view;
  const where = view !== 'next' && servers.length === 1 ? servers[0].name : account.servers.length === 1 ? placesOf(account)[0]?.name ?? 'the server' : 'each server';
  const system = windows ? 'windows' : 'posix'; $('key-dialog').dataset.system = system;
  for (const choice of $('key-system').querySelectorAll('.segment')) choice.setAttribute('aria-pressed', String(choice.dataset.system === system));
  $('key-step-open').textContent = windows ? `On ${where}, open PowerShell signed in as ${who}. If ${who} is an administrator there, open it with Run as administrator.` : `On ${where}, open a terminal signed in as ${who}.`;
  $('key-command-head').textContent = `${windows ? 'PowerShell' : 'Shell'} on ${where}, as ${who}`;
  $('key-command').textContent = view === 'replace' || view === 'instead' ? '' : (windows ? windowsKeyCommand : keyCommand)(view === 'next' ? account.next : account.line, who);
}
$('key-system')?.addEventListener('click', event => {
  const choice = event.target.closest('.segment');
  if (!choice || !keyAccount || !keyShown) return;
  keyAccount.windows = choice.dataset.system === 'windows'; paintKeySystem();
});
// Making a key shows its line next; switching or dropping one ends the task.
async function keyChange(path, method, body, said, stay = false) {
  const at = keyAccount;
  if (!at) return;
  await request(`/api/accounts/${at.account}/${path}`, method, body);
  await refreshPage();
  const account = accountById(at.account);
  if (stay && account && $('key-dialog').open) showKey(account); else $('key-dialog').close();
  if (said) notice(said);
}
click('key-make', () => keyChange('next', 'POST', {}, '', true));
// The switch names the key this sheet showed, so a key made again elsewhere
// meanwhile is never switched to unseen.
click('key-switch', async () => {
  const account = keyShown?.account;
  if (!keyAccount || account?.id !== keyAccount.account || !sshPrintOK(account.next_fingerprint)) return;
  const all = account.servers.length, on = all > 1 ? ` on all ${all} servers` : '';
  await keyChange('switch', 'POST', { fingerprint: account.next_fingerprint }, account.kind === 'password' ? `${account.username} uses the key now${on}. Keybash has forgotten the password.` :
    `${account.username} uses the new key now${on}. The old key is destroyed: its line can come off ${all > 1 ? 'them' : 'the server'}.`);
});
click('key-keep', () => keyChange('next', 'DELETE', {}, accountById(keyAccount?.account)?.kind === 'password' ? 'The key was destroyed. The password stays.' : 'The new key was destroyed. The current one stays.'));
$('key-close')?.addEventListener('click', () => $('key-dialog').close());
$('key-dialog')?.addEventListener('close', () => { keyAccount = null; });

// ── A password changed on the servers, then here ────────────────────────
let secretAccount = null;
// Where a change to an account holds, for the notice that says it was made.
function whereOn(account) {
  const servers = placesOf(account);
  return servers.length > 1 ? ` on its ${servers.length} servers` : servers.length ? ` on ${servers[0].name}` : '';
}
// With instead, a key account changes to a password (ADR 0018): it applies
// at once and the key is destroyed, so the sheet says so before it is sent.
function openSecret(account, { instead = false } = {}) {
  if (busy) return;
  const servers = placesOf(account), name = account.username;
  secretAccount = { account: account.id, name, where: whereOn(account), instead, count: servers.length }; dialogNotice('');
  $('secret-dialog').dataset.view = instead ? 'instead' : 'change';
  $('secret-title').textContent = instead ? `Use a password for ${name}?` : `New password for ${name}`; $('secret-new').value = '';
  $('secret-label').textContent = instead ? `The password ${name} has` : 'The account’s new password';
  $('secret-submit').textContent = instead ? 'Use the password' : 'Save the password';
  if (instead) $('secret-lead').textContent = `Type the password ${name} has on ${servers.length > 1 ? `its ${servers.length} servers, the same on each` : servers[0]?.name ?? 'the server'}. ` +
    `Keybash uses it from the next session on and destroys the key${account.next ? ' and the new one waiting' : ''} at once; open sessions stay.`;
  else $('secret-lead').textContent = servers.length > 1 ? `Change it on all ${servers.length} servers first, then type the new one here. Keybash uses it on each from the next session on; open sessions stay.` :
    `Change it on ${servers[0]?.name ?? 'the server'} first, then type the new one here. Keybash uses it from the next session on; open sessions stay.`;
  $('secret-dialog').showModal(); $('secret-new').focus();
}
$('secret-cancel')?.addEventListener('click', () => $('secret-dialog').close());
$('secret-dialog')?.addEventListener('close', () => { secretAccount = null; $('secret-new').value = ''; });
bind('secret-form', async () => {
  const at = secretAccount, secret = $('secret-new').value;
  $('secret-new').value = '';
  if (!at) return;
  await request(`/api/accounts/${at.account}/${at.instead ? 'use-password' : 'password'}`, 'POST', { secret });
  $('secret-dialog').close(); await refreshPage();
  notice(at.instead ? `Keybash signs in as ${at.name}${at.where} with the password from now on. The key is destroyed: its line can come off ${at.count > 1 ? 'the servers' : 'the server'}.` :
    `Keybash uses the new password for ${at.name}${at.where} from the next session on.`);
});

// ── Who signs in with an account ─────────────────────────────────────────
// Someone ticked who is not on it yet comes with how they connect (ADR 0019):
// on an account where anyone needs approval, Needs approval unless changed.
let peopleAccount = null;
function modeBox(gated) {
  const box = make('span', 'select-box mode-box'), select = make('select', 'person-mode');
  select.setAttribute('aria-label', 'How they connect');
  for (const [value, words] of [['yes', 'Needs approval'], ['no', 'Connects directly']]) { const option = make('option', '', words); option.value = value; select.append(option); }
  select.value = gated ? 'yes' : 'no';
  box.append(select); return box;
}
function openPeople(account) {
  if (busy) return;
  const count = account.servers.length, rule = account.needs_approval.length > 0;
  peopleAccount = { account: account.id, had: [...account.people], name: account.username, where: whereOn(account) }; dialogNotice('');
  $('people-title').textContent = `Who signs in as ${account.username}?`;
  $('people-lead').textContent = `The people ticked sign in as this account${count > 1 ? `, and reach all ${count} servers it is on` : ''}${rule ? ', those who need approval only for a time approved' : ''}. Taking someone off ends their open sessions through it at once.`;
  peopleChoices($('people-choices'), 'People', new Set(account.people), eligible());
  for (const label of $('people-choices').querySelectorAll('.role-option')) {
    const id = label.querySelector('input').value, words = label.querySelector('.role-text span');
    if (account.people.includes(id)) { if (rule) words.textContent = `${words.textContent} · ${account.needs_approval.includes(id) ? 'needs approval' : 'connects directly'}`; }
    else label.querySelector('.role-text').append(modeBox(rule));
  }
  paintPeopleModes(); $('people-dialog').showModal();
}
// How someone ticked connects shows while they are ticked.
function paintPeopleModes() {
  if (!peopleAccount) return;
  for (const box of document.querySelectorAll('#people-choices .mode-box')) box.hidden = !box.closest('.role-option').querySelector('input').checked;
}
$('people-form')?.addEventListener('change', paintPeopleModes);
$('people-cancel')?.addEventListener('click', () => $('people-dialog').close());
$('people-dialog')?.addEventListener('close', () => { peopleAccount = null; });
bind('people-form', async () => {
  const at = peopleAccount;
  if (!at) return;
  const chosen = new Set([...document.querySelectorAll('#people-choices input:checked')].map(input => input.value).filter(idOK));
  const base = `/api/accounts/${at.account}`;
  const modeOf = id => [...document.querySelectorAll('#people-choices input:checked')].find(input => input.value === id)?.closest('.role-option').querySelector('.person-mode')?.value === 'yes' ? 'yes' : 'no';
  const sends = [...[...chosen].filter(id => !at.had.includes(id)).map(id => [`${base}/grant`, { person: id, needs_approval: modeOf(id) }]),
    ...at.had.filter(id => !chosen.has(id)).map(id => [`${base}/revoke`, { person: id }])];
  for (const [path, body] of sends) await request(path, 'POST', body);
  $('people-dialog').close(); await refreshPage(); notice(`Saved who signs in as ${at.name}${at.where}.`);
});

// ── One person on one account: blocked, and when it ends (ADR 0016) ─────
// The sheet reads the account as the list has it now, and follows it after
// each change; it closes when the person is no longer on it.
let termAt = null;
const termGlyphs = () => {
  $('term-block-icon')?.replaceChildren(glyph('lock', 'term-icon-glyph')); $('term-approval-icon')?.replaceChildren(glyph('ask', 'term-icon-glyph'));
  $('term-until-icon')?.replaceChildren(glyph('clock', 'term-icon-glyph'));
};
termGlyphs();
// A moment as a datetime-local field takes it: the viewer's own time, to the minute.
function localField(seconds) {
  const d = new Date(seconds * 1000), pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
// The bounds the gateway takes: at least a minute ahead, at most 366 days. The
// page asks for two minutes, so a moment chosen slowly still arrives in time.
const untilBounds = () => { const now = Math.floor(Date.now() / 1000); return [now + 120, now + 366 * 86400 - 60]; };
function termAccount() {
  const account = termAt && accountById(termAt.account);
  return account?.people.includes(termAt.person) ? account : null;
}
function paintTerm() {
  const account = termAccount();
  if (!account) { if ($('term-dialog').open) $('term-dialog').close(); return; }
  const term = termOf(account, termAt.person), servers = placesOf(account);
  $('term-title').textContent = `${nameOf(termAt.person)} on ${account.username}`;
  $('term-where').textContent = servers.length === 1 ? `${servers[0].name} · ${kindWords(servers[0].protocol)}` : `What you set here holds on all ${servers.length} of its servers.`;
  $('term-block-part').dataset.term = term.blocked ? 'blocked' : 'open';
  $('term-block-state').textContent = term.blocked ? 'Blocked' : 'Can connect';
  $('term-block').textContent = term.blocked ? 'Unblock' : 'Block';
  $('term-block').className = term.blocked ? 'secondary' : 'secondary destructive';
  $('term-until-part').dataset.term = term.until ? 'until' : 'none';
  $('term-until-state').textContent = term.until ? `Until ${momentWords(term.until)}` : 'No end set';
  $('term-clear').hidden = !term.until;
  // How they connect (ADR 0019): needing approval takes access away at once,
  // after a question; connecting directly gives it.
  const gated = account.needs_approval.includes(termAt.person), who = nameOf(termAt.person);
  $('term-approval-part').dataset.term = gated ? 'approval' : 'direct';
  $('term-approval-state').textContent = !gated ? 'Connects directly' : approvedNow(term) ? `Approved until ${momentWords(term.open)}` : 'Needs approval';
  $('term-approval').textContent = !gated ? 'Require approval' : 'Let connect directly';
  $('term-approval').className = gated ? 'secondary' : 'secondary destructive';
  $('term-approval-hint').textContent = (gated ? `${who} connects only for a time a request approved. Letting them connect directly lets them in without asking: to keep them out, take them off instead.` :
    `${who} connects without asking. Requiring approval ends their sessions through it at once; from then on they ask, and connect for the time approved.`);
  const [soonest, latest] = untilBounds();
  $('term-until').min = localField(soonest); $('term-until').max = localField(latest);
  $('term-until').value = term.until ? localField(term.until) : '';
  $('term-set').textContent = term.until ? 'Change end' : 'Set end';
}
function openTerm(account, person) {
  if (busy) return;
  termAt = { account: account.id, person }; dialogNotice('');
  paintTerm(); $('term-dialog').showModal();
}
$('term-cancel')?.addEventListener('click', () => $('term-dialog').close());
$('term-dialog')?.addEventListener('close', () => { termAt = null; });
async function changeTerm(action, body, words) {
  const at = termAt;
  if (!at || !termAccount()) return;
  try { await request(`/api/accounts/${at.account}/${action}`, 'POST', { person: at.person, ...body }); }
  catch (error) {
    if (error?.status === 400 && action === 'until') error.status = 'until-bounds';
    throw error;
  }
  await refreshPage();
  if (termAt === at) paintTerm();
  notice(words);
}
click('term-approval', async () => {
  const account = termAccount();
  if (!account) return;
  const at = termAt, who = nameOf(at.person), as = account.username;
  if (account.needs_approval.includes(at.person)) { await changeTerm('approval-lift', {}, `${who} connects to ${as} directly now.`); return; }
  askApproval(null, account, at.person, () => { void run(() => changeTerm('approval-require', {}, `${who} needs approval for ${as} now. Their sessions through it ended.`)); });
});
click('term-block', async () => {
  const account = termAccount();
  if (!account) return;
  const blocked = termOf(account, termAt.person).blocked, who = nameOf(termAt.person), as = account.username;
  await changeTerm(blocked ? 'unblock' : 'block', {}, blocked ? `${who} can connect as ${as} again.` : `${who} is blocked on ${as}. Their sessions through it ended.`);
});
click('term-clear', async () => {
  if (!termAt) return;
  await changeTerm('until', { until: '' }, `${nameOf(termAt.person)}’s access no longer ends by itself.`);
});
// A quick choice fills the field; Set end sends it.
// The moment a quick choice stands for, in milliseconds.
function presetAt(button) {
  if (button.dataset.today === undefined) return Date.now() + Number(button.dataset.hours ?? 0) * 3600000;
  const end = new Date(); end.setHours(23, 59, 0, 0);
  if (end.getTime() - Date.now() < 180000) end.setDate(end.getDate() + 1);
  return end.getTime();
}
document.querySelectorAll('#term-presets button').forEach(button => button.addEventListener('click', () => {
  $('term-until').value = localField(Math.floor(presetAt(button) / 1000));
  dialogNotice('');
}));
bind('term-form', async () => {
  if (!termAt) return;
  const chosen = Math.floor(new Date($('term-until').value).getTime() / 1000), [soonest, latest] = untilBounds();
  if (!Number.isSafeInteger(chosen) || chosen < soonest - 30 || chosen > latest) { notice(errorMessage({ status: 'until-bounds' })); return; }
  await changeTerm('until', { until: String(chosen) }, `${nameOf(termAt.person)} can use it until ${momentWords(chosen)}.`);
});

// ── What runs on a server: the mark on its cards ─────────────────────────
function openSystemPicker(server) {
  if (busy) return;
  $('system-title').textContent = `What runs on ${server.name}?`;
  systemGrid($('system-grid'), server.system, name => { void run(async () => {
    await request(`/api/servers/${server.id}/system`, 'POST', { system: name });
    $('system-dialog').close(); await refreshServer(server.id);
  }); });
  $('system-dialog').showModal();
}
$('system-cancel')?.addEventListener('click', () => $('system-dialog').close());

// ── Adding, editing and checking a server ────────────────────────────────
// Why a server request was refused, in the words of the step that asked.
function serverError(error, adding = false, protocol = 'ssh') {
  const rdp = protocol === 'rdp';
  const words = { 400: 'server-input', 403: 'outside', 409: adding ? (rdp ? 'print-differs' : 'changed') : 'listed', 422: 'rdp-unfit', 502: rdp ? 'rdp-unreachable' : 'unreachable' };
  return Object.hasOwn(words, error.status) ? Object.assign(new Error('server refused'), { status: words[error.status] }) : error;
}
function serverStep(checking) {
  const rdp = serverProtocol === 'rdp';
  $('server-check').hidden = !checking || rdp; $('server-paste').hidden = !checking || !rdp;
  $('server-submit').textContent = checking ? 'Add server' : rdp ? 'Continue' : 'Read identity';
  // Each identity is compared for itself: no tick and no line for one before.
  $('server-print').textContent = ''; $('server-same').checked = false; $('server-answer').value = ''; $('server-verify').checked = true;
  if (!checking) scanned = null; else if (rdp) serverVerify();
}
// A desktop is checked on its own screen unless the administrator unticks it:
// then the page says what that risks, and the button says what it does.
function serverVerify() {
  const verify = $('server-verify').checked;
  $('server-steps').hidden = !verify; $('server-unchecked').hidden = verify;
  $('server-submit').textContent = verify ? 'Add server' : 'Add without checking';
}
function identityVerify() {
  const verify = $('identity-verify').checked, same = scanned?.same === true;
  $('identity-steps').hidden = !verify; $('identity-unchecked').hidden = verify;
  $('identity-submit').textContent = same ? 'Compare and mark checked' : verify ? 'Compare and accept' : 'Accept without checking';
}
$('server-verify')?.addEventListener('change', () => { serverVerify(); if ($('server-verify').checked) $('server-answer').focus(); });
$('identity-verify')?.addEventListener('change', () => { identityVerify(); if ($('identity-verify').checked) $('identity-answer').focus(); });
// SSH or a desktop: the words and the usual port follow the choice, and a port
// someone typed themselves stays.
// The picture on a new server's cards, chosen beside its name. Until one is
// chosen it follows the kind: Windows for a desktop, none for a terminal.
let serverMark = null, serverMarkChosen = false;
function paintServerMark() {
  const tile = $('server-mark-tile'); tile.replaceChildren(); delete tile.dataset.system; delete tile.dataset.tone; tile.style.removeProperty('--mark');
  if (systems[serverMark]) { paintTile(tile, serverMark); tile.append(systemMark(serverMark)); }
  else tile.append(glyph(serverProtocol === 'rdp' ? 'rdp' : 'ssh', 'server-glyph'));
  $('server-mark-name').textContent = `Picture on its cards: ${systems[serverMark]?.title ?? 'none'}. Choose`;
}
function showServerMarks(open) {
  $('server-marks').hidden = !open; $('server-mark').setAttribute('aria-expanded', String(open));
  if (!open) return;
  systemGrid($('server-marks'), serverMark, name => {
    serverMark = name; serverMarkChosen = true; paintServerMark(); showServerMarks(false); $('server-mark').focus();
  });
  $('server-marks').querySelector('[aria-pressed=true]')?.focus();
}
$('server-mark')?.addEventListener('click', () => { if (!busy) showServerMarks($('server-marks').hidden); });
function chooseServerKind(protocol) {
  serverProtocol = protocol; const rdp = protocol === 'rdp';
  if (!serverMarkChosen) serverMark = rdp ? 'windows' : null;
  paintServerMark();
  document.querySelectorAll('#server-kind .segment').forEach(segment => segment.setAttribute('aria-pressed', String(segment.dataset.protocol === protocol)));
  $('server-lead').textContent = rdp ? 'You compare its certificate with a line from the server’s own screen before it is added.' : 'Keybash reads its identity, and you compare it on the server’s own console before it is added.';
  $('server-port-label').textContent = rdp ? 'RDP port' : 'SSH port';
  if (['', '22', '3389'].includes($('server-port').value)) $('server-port').value = rdp ? '3389' : '22';
  serverStep(false);
}
document.querySelectorAll('#server-kind .segment').forEach(segment => segment.addEventListener('click', () => { if (!busy) chooseServerKind(segment.dataset.protocol); }));
// Edit a server: its name, and where it is (ADR 0005). A server that moved
// keeps its accounts, the people on them and its record. At the new address
// Keybash reads it first: the identity pinned now moves with it as it is, and
// a different one is pinned only as the administrator compares it on the
// server's own console, as when it was added. Only a server at an IP address
// moves; one at a DNS name came from the server file.
const atAddress = server => server.addresses.length === 1 && server.addresses[0] === server.hostname;
function editMoves() {
  const server = pendingServer;
  return Boolean(server) && atAddress(server) && ($('edit-address').value.trim().toLowerCase() !== server.hostname || $('edit-port').value.trim() !== String(server.port));
}
// The step the sheet is at: where the server is, or the comparison a
// different identity at the new address needs.
function editStep(check = '') {
  $('edit-check').hidden = check !== 'ssh'; $('edit-paste').hidden = check !== 'rdp';
  $('edit-print').textContent = ''; $('edit-same').checked = false; $('edit-answer').value = ''; $('edit-verify').checked = true;
  if (!check) scanned = null;
  editWords();
}
function editWords() {
  const check = scanned?.check, verify = $('edit-verify').checked;
  $('edit-steps').hidden = check === 'rdp' && !verify; $('edit-unchecked').hidden = check !== 'rdp' || verify;
  $('edit-moves').hidden = !editMoves() || Boolean(check);
  $('edit-submit').textContent = check === 'ssh' ? 'Save with the new key' : check === 'rdp' ? (verify ? 'Compare and save' : 'Save without checking') : 'Save';
}
function openEdit(server) {
  if (busy) return;
  pendingServer = server; dialogNotice('');
  const moves = atAddress(server);
  $('edit-name').value = server.name; $('edit-address').value = moves ? server.hostname : ''; $('edit-port').value = String(server.port);
  $('edit-port-label').textContent = server.protocol === 'rdp' ? 'RDP port' : 'SSH port';
  $('edit-place').hidden = !moves; $('edit-address').required = $('edit-port').required = moves;
  $('edit-fixed').hidden = moves;
  $('edit-fixed').textContent = moves ? '' : `It is at the DNS name ${server.hostname} (${server.addresses.join(', ')}), from the server file. Only a server at an IP address moves here: to move this one, add it again at its new address.`;
  // Only an administrator's own server may be taken unchecked.
  $('edit-verify-choice').hidden = !server.added_by;
  editStep(); $('edit-dialog').showModal(); $('edit-name').focus();
}
// Checking a server's identity reads it again; a different key is accepted
// only after the administrator compares it on the server's console. For a
// desktop the page never learns the new fingerprint: the administrator brings
// it from the server's own screen, so it cannot be accepted without looking.
async function openIdentity(server) {
  const rdp = server.protocol === 'rdp';
  pendingServer = server; scanned = null;
  $('identity-title').textContent = `Identity of ${server.name}`; $('identity-pinned').textContent = server.fingerprint; $('identity-now').textContent = 'Reading the server…';
  $('identity-change').hidden = true; $('identity-paste').hidden = true; $('identity-submit').hidden = true; $('identity-same').checked = false; $('identity-answer').value = ''; dialogNotice('');
  $('identity-dialog').showModal();
  let data;
  try { data = await request(`/api/servers/${server.id}/scan`, 'POST', {}); }
  catch (error) { $('identity-now').textContent = 'It could not be read.'; throw serverError(error, false, server.protocol); }
  if (rdp ? typeof data?.same !== 'boolean' || !Number.isInteger(data.expires) : !sshPrintOK(data?.fingerprint) || data.algorithm !== 'ssh-ed25519') throw new Error('invalid identity');
  if (pendingServer !== server || !$('identity-dialog').open) return;
  if (rdp) {
    // What was just read also settles the mark on the page.
    await refreshServer(server.id);
    if (pendingServer !== server || !$('identity-dialog').open) return;
    if (data.same && server.certificate === 'expired') { $('identity-now').textContent = 'The same certificate, and it has ended. Restart Remote Desktop Services on the server: Windows then makes a new one.'; return; }
    if (data.same && !server.unchecked) { $('identity-now').textContent = 'The same certificate: nothing to do.'; return; }
    // A different certificate is accepted with the check, or without it if the
    // administrator unticks it; an unchecked one that is the same is only ever
    // marked checked, so there the check cannot be unticked.
    scanned = { id: server.id, rdp: true, same: data.same };
    $('identity-now').textContent = data.same ? 'The same certificate, not checked yet.' : 'A different certificate.';
    $('identity-why').textContent = data.same ? 'Keybash kept this certificate without comparing it on the server’s own screen. Compare it now to be sure it is your server.' : 'Usually this means Windows renewed its own certificate, but someone in between would look the same. So check it on the server.';
    $('identity-after').textContent = data.same ? 'If it matches, the server is marked checked. Nothing else changes for anyone.' : 'If it matches, the new identity is pinned for everyone. Open sessions to this server end, and new ones use it.';
    $('identity-verify').checked = true; $('identity-verify-choice').hidden = data.same; identityVerify();
    $('identity-paste').hidden = false; $('identity-submit').hidden = false; $('identity-answer').focus();
    return;
  }
  if (data.fingerprint === server.fingerprint) { $('identity-now').textContent = `${data.fingerprint}\nThe same: nothing to do.`; return; }
  scanned = { id: server.id, fingerprint: data.fingerprint };
  $('identity-now').textContent = data.fingerprint; $('identity-change').hidden = false; $('identity-submit').hidden = false;
  $('identity-submit').textContent = 'Accept new identity';
}
// A new server's folder: the folders in name order, or none, shown only when
// there are folders. Its tile is the folder heads' own, and goes quiet for
// none, as Other servers' does.
function fillServerFolder(chosen) {
  const pick = $('server-folder-pick');
  pick.replaceChildren(new Option('No folder', ''), ...folderList.map(folder => new Option(folder.name, folder.id)));
  pick.value = folderOf(chosen) ? chosen : '';
  $('server-folder-field').hidden = !folderList.length;
  markServerFolder();
}
function markServerFolder() { $('server-folder-box').toggleAttribute('data-none', !$('server-folder-pick').value); }
$('server-folder-pick')?.addEventListener('change', markServerFolder);
// Add a server: from the page's button into no folder, or from a folder's own
// head or its empty note, into that folder.
function openAddServer(folder = '') {
  if (busy || !adding) return;
  $('server-form').reset(); dialogNotice('');
  serverMark = null; serverMarkChosen = false; showServerMarks(false);
  $('server-kind').hidden = !(serverKinds.ssh && serverKinds.rdp); $('server-no-rdp').hidden = serverKinds.rdp;
  chooseServerKind(serverKinds.ssh ? 'ssh' : 'rdp');
  fillServerFolder(folder);
  $('server-dialog').showModal(); $('server-name').focus();
}
$('add-server')?.addEventListener('click', () => openAddServer());
// Changing where the server is after it was read starts the comparison over.
for (const id of ['server-address', 'server-port']) $(id)?.addEventListener('input', () => { if (scanned) serverStep(false); });
$('server-cancel')?.addEventListener('click', () => $('server-dialog').close());
$('server-dialog')?.addEventListener('close', () => serverStep(false));
bind('server-form', async () => {
  const name = oneLine($('server-name').value), address = $('server-address').value.trim().toLowerCase(), port = $('server-port').value.trim(), protocol = serverProtocol, rdp = protocol === 'rdp';
  if (!scanned || scanned.address !== address || scanned.port !== port) {
    let data;
    try { data = await request('/api/servers/scan', 'POST', { protocol, address, port }); }
    catch (error) { throw serverError(error, false, protocol); }
    if (rdp ? !Number.isInteger(data?.expires) : !sshPrintOK(data?.fingerprint) || data.algorithm !== 'ssh-ed25519') throw new Error('invalid identity');
    if (!$('server-dialog').open) return;
    if (protocol !== serverProtocol || address !== $('server-address').value.trim().toLowerCase() || port !== $('server-port').value.trim()) throw Object.assign(new Error('address changed'), { status: 'address-changed' });
    serverStep(true); scanned = { address, port, fingerprint: data.fingerprint };
    if (rdp) $('server-answer').focus(); else $('server-print').textContent = data.fingerprint;
    return;
  }
  let fingerprint = scanned.fingerprint;
  const unchecked = rdp && !$('server-verify').checked;
  if (rdp) fingerprint = unchecked ? 'unchecked' : pastedPrint('server-answer');
  else if (!$('server-same').checked) { notice('Compare the fingerprint on the server’s console first, then tick “It is the same”.'); return; }
  const folder = $('server-folder-field').hidden ? '' : $('server-folder-pick').value;
  if (folder && !idOK(folder)) return;
  let made;
  try { made = await request('/api/servers', 'POST', { protocol, name, address, port, fingerprint, folder }); }
  catch (error) {
    if (error.status === 409 && !rdp) serverStep(false);
    // The folder was deleted since the sheet showed it: say so, and offer the
    // folders there are now. Everything else typed stays.
    if (error.status === 404 && folder) {
      try { await loadServers(); } catch { folderList = folderList.filter(item => item.id !== folder); }
      fillServerFolder('');
      throw Object.assign(new Error('folder gone'), { status: 'folder-gone' });
    }
    throw serverError(error, !unchecked, protocol);
  }
  if (!idOK(made?.id)) throw new Error('invalid server');
  // On the Servers page its folder shows open, with the new server in it.
  if (folder) setClosed(`s:${folder}`, false);
  // Its picture next. It changes nothing about how Keybash connects, so a
  // refusal leaves the server added without one, to choose on its page.
  let marked = true;
  if (systems[serverMark]) { try { await request(`/api/servers/${made.id}/system`, 'POST', { system: serverMark }); } catch { marked = false; } }
  $('server-dialog').close();
  // Straight on to the server's own page and its first account.
  await go(`/servers/${made.id}`);
  // The folder it went into, by its name now, as the gateway keeps it.
  const added = serverById(made.id), into = folderOf(added ? added.folder : folder)?.name ?? '';
  const said = `${name} was added${into ? ` to ${into}` : ''}${unchecked ? ', not checked' : ''}.`;
  const lost = marked ? '' : 'Its picture was not saved; choose it under Settings.';
  // The sheet that opens says it in its first line; its notice holds only
  // what that line leaves out.
  if (added) { busy = false; openAccountForm(added, said); busy = true; notice(lost); }
  else notice([said, lost].filter(Boolean).join(' '));
});
$('edit-cancel')?.addEventListener('click', () => $('edit-dialog').close());
$('edit-dialog')?.addEventListener('close', () => { pendingServer = null; editStep(); });
// Changing where it goes after it was read starts the comparison over.
for (const id of ['edit-address', 'edit-port']) $(id)?.addEventListener('input', () => { if (scanned) { notice(''); editStep(); } else editWords(); });
$('edit-verify')?.addEventListener('change', () => { notice(''); editWords(); if ($('edit-verify').checked) $('edit-answer').focus(); });
bind('edit-form', async () => {
  const server = pendingServer, name = oneLine($('edit-name').value);
  if (!server) return;
  const rdp = server.protocol === 'rdp', address = $('edit-address').value.trim().toLowerCase(), port = $('edit-port').value.trim();
  let moved = '', changed = false;
  if (editMoves()) {
    // First read it where it is to go. The identity pinned now moves on at
    // once; a different one waits for the comparison.
    if (!scanned || scanned.address !== address || scanned.port !== port) {
      let data;
      try { data = await request(`/api/servers/${server.id}/address-scan`, 'POST', { address, port }); }
      catch (error) { throw serverError(error, false, server.protocol); }
      if (typeof data?.same !== 'boolean' || (rdp ? !Number.isInteger(data.expires) : !sshPrintOK(data.fingerprint) || data.algorithm !== 'ssh-ed25519')) throw new Error('invalid identity');
      if (pendingServer !== server || !$('edit-dialog').open) return;
      if (address !== $('edit-address').value.trim().toLowerCase() || port !== $('edit-port').value.trim()) throw Object.assign(new Error('address changed'), { status: 'address-changed' });
      scanned = { address, port, same: data.same, check: data.same ? '' : rdp ? 'rdp' : 'ssh', fingerprint: data.fingerprint };
      if (!data.same) {
        editStep(scanned.check);
        if (rdp) $('edit-answer').focus();
        else { $('edit-pinned').textContent = server.fingerprint; $('edit-print').textContent = data.fingerprint; $('edit-same').focus(); }
        return;
      }
    }
    let fingerprint = server.fingerprint;
    const unchecked = scanned.check === 'rdp' && !$('edit-verify').checked;
    if (scanned.check === 'rdp') fingerprint = unchecked ? 'unchecked' : pastedPrint('edit-answer');
    else if (scanned.check === 'ssh') {
      if (!$('edit-same').checked) { notice('Compare the fingerprint on the server’s console first, then tick the box.'); return; }
      fingerprint = scanned.fingerprint;
    }
    try { await request(`/api/servers/${server.id}/address`, 'POST', { address, port, fingerprint }); }
    catch (error) {
      // A pasted line that differs says so; otherwise what answers there
      // changed since it was read, so the next Save reads it again.
      if (error.status !== 409) throw serverError(error, false, server.protocol);
      const status = scanned.check === 'rdp' && !unchecked ? 'print-differs' : 'changed';
      if (status === 'changed') editStep();
      throw Object.assign(new Error('server refused'), { status });
    }
    moved = `${hostPort(address, port)}${!scanned.check ? '' : unchecked ? ', with a new identity not checked yet' : ', with its new identity'}`;
    // From here the sheet holds the server where it is now, so a name refused
    // next is saved again on its own, with no second move.
    pendingServer = await refreshServer(server.id) ?? server; editStep();
  }
  if (name !== server.name) { await request(`/api/servers/${server.id}/name`, 'POST', { name }); changed = true; }
  $('edit-dialog').close(); await refreshServer(server.id);
  if (moved) notice(`${name} moved to ${moved}. Open sessions to it were closed.`);
  else if (changed) notice('Saved.');
});
$('identity-cancel')?.addEventListener('click', () => $('identity-dialog').close());
$('identity-dialog')?.addEventListener('close', () => { pendingServer = null; scanned = null; });
bind('identity-form', async () => {
  const server = pendingServer, next = scanned;
  if (!server || next?.id !== server.id) return;
  let fingerprint = next.fingerprint;
  const unchecked = next.rdp && !next.same && !$('identity-verify').checked;
  if (next.rdp) fingerprint = unchecked ? 'unchecked' : pastedPrint('identity-answer');
  else if (!$('identity-same').checked) { notice('Compare the fingerprint on the server’s console first, then tick the box.'); return; }
  try { await request(`/api/servers/${server.id}/key`, 'POST', { fingerprint }); }
  catch (error) { throw serverError(error, true, server.protocol); }
  $('identity-dialog').close(); await refreshServer(server.id);
  notice(next.same ? `${server.name} is checked now.` : `New identity pinned for ${server.name}${unchecked ? ', not checked' : ''}. Open sessions to it were closed; new ones use it.`);
});

// ── People ───────────────────────────────────────────────────────────────
const codeOK = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
// A one-time code from an administrator or the operator, as pasted: spaces
// around it are dropped, and a code of the wrong shape is refused here, before
// it costs an attempt. Only its field is cleared then, so the passwords typed
// beside it need not be typed again.
function pastedCode(id) {
  const code = $(id).value.trim();
  if (codeOK(code)) return code;
  $(id).value = ''; throw Object.assign(new Error('code shape'), { status: 'code-shape' });
}
// The one-time code for an invite or a reset, shown once to give to the person.
// With the steps that person takes: an invite is accepted with "I have an
// invite"; after a reset they sign in as usual and the phone setup asks for
// the code. Each step is text, with the words they click in bold.
const codeSteps = {
  invite: [['Give them the code apart from their username, for example by phone.'], ['On the Keybash sign-in page they choose ', 'I have an invite', ', enter both and choose their own password.'], ['Then they set up their authenticator. The code works once and expires in 72 hours.']],
  reset: [['Give them the code by another channel, for example by phone.'], ['They sign in as usual with their own username and password, not with ', 'I have an invite', '.'], ['Keybash then asks for this code and shows a new QR code for their authenticator. The code works once and expires in 72 hours.']],
  password: [['Give them the code by another channel, for example by phone.'], ['On the Keybash sign-in page they choose ', 'Forgot password?', ' and enter their username, this code and their current authentication code.'], ['Then they choose a new password. The code works once and expires in 72 hours.']],
};
// What a person had before starting over, for whoever gives it back.
let had = '';
const hadWords = person => {
  const list = signInsOf(person.id).map(account => `${whereWords(account)} as ${account.username}`);
  return ` They had: ${[roleWords[person.role], ...list.slice(0, 8), ...list.length > 8 ? [`${list.length - 8} more accounts`] : []].join('; ')}.`;
};
const codeDialogs = {
  invite: { title: name => `Invite for ${name}`, lead: name => `This code is shown only now. With it, ${name} chooses their own password: you never learn it.`, steps: codeSteps.invite },
  newcode: { title: name => `New invite code for ${name}`, lead: name => `This code is shown only now and replaces the earlier one. With it, ${name} chooses their own password: you never learn it.`, steps: codeSteps.invite },
  reset: { title: name => `New authenticator code for ${name}`, lead: name => `This code is shown only now. ${name} signs in with their own password, then enters it to set up a new authenticator. The code alone opens nothing.`, steps: codeSteps.reset },
  password: { title: name => `Password reset code for ${name}`, lead: name => `This code is shown only now. ${name} needs it with their current authentication code to choose a new password: the code alone opens nothing.`, steps: codeSteps.password },
  restart: { title: name => `New invite for ${name}`, lead: name => `${name}’s password and authenticator stopped working. This code is shown only now; with it, ${name} chooses a new password and sets up an authenticator.`, steps: codeSteps.invite, last: () => [[`They come back as a user on no server. Give them what they need once they have signed in.${had}`]] },
};
// What a person lost decides the reset: a phone keeps the password, a
// password keeps the phone, and losing both starts the account over.
const resetKinds = {
  phone: { path: 'reset', word: 'Make authenticator code', dialog: 'reset', done: name => `${name}’s authenticator was reset.` },
  password: { path: 'password', word: 'Make password code', dialog: 'password', done: name => `${name} has a password reset code.` },
  restart: { path: 'restart', word: 'Start over', dialog: 'restart', done: name => `${name} starts over with a new invite, as a user on no server.` },
};
function chooseReset() {
  const kind = document.querySelector('input[name=reset-kind]:checked')?.value;
  if (!Object.hasOwn(resetKinds, kind)) return;
  $('reset-submit').textContent = resetKinds[kind].word; $('reset-submit').classList.toggle('danger', kind === 'restart');
}
function openReset(person) {
  if (busy) return;
  pendingPerson = person; $('reset-title').textContent = `Reset access for ${person.username}`; dialogNotice('');
  // With Passkeys only, their password signs nothing in: their authenticator
  // is the way back from lost passkeys.
  if (person.passkeysOnly) $('reset-dialog').dataset.only = ''; else delete $('reset-dialog').dataset.only;
  document.querySelectorAll('input[name=reset-kind]').forEach(input => { input.checked = input.value === 'phone'; input.disabled = person.passkeysOnly === true && input.value === 'password'; });
  chooseReset(); $('reset-dialog').showModal();
}
function showCode(code, name, kind) {
  if (!codeOK(code) || !Object.hasOwn(codeDialogs, kind)) throw new Error('invalid code');
  const dialog = codeDialogs[kind];
  $('code-title').textContent = dialog.title(name); $('code-lead').textContent = dialog.lead(name);
  $('code-steps').replaceChildren(...[...dialog.steps, ...dialog.last?.() ?? []].map(parts => {
    const step = document.createElement('li');
    parts.forEach((part, i) => { if (i % 2) step.append(make('strong', '', part)); else step.append(part); });
    return step;
  }));
  $('person-code').textContent = code; $('code-dialog').showModal();
}
function openRole(person) {
  if (busy) return;
  pendingPerson = person; $('role-title').textContent = `Change role for ${person.username}`; dialogNotice('');
  document.querySelectorAll('input[name=person-role]').forEach(input => { input.checked = input.value === person.role; });
  $('role-dialog').showModal();
}
// Where a person signs in: every account that lists them, on every server.
const signInsOf = id => accountList.filter(account => account.people.includes(id));
// A person as a row: who, which role, in what state, and where they sign in.
// Nothing about their password or phone is ever part of it.
const passkeyWords = person => person.passkeys ? `${person.passkeys} passkey${person.passkeys === 1 ? '' : 's'}` : '';
const onlyWords = person => person.passkeysOnly ? 'Passkeys only' : '';
function personRow(person) {
  const row = make('article', 'record person'); row.dataset.person = person.id;
  const tile = make('span', 'record-icon', person.username[0]); tile.setAttribute('aria-hidden', 'true');
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  name.append(pageLink(`/users/${person.id}`, person.username, 'record-link'));
  titles.append(name, make('p', 'record-meta', [roleWords[person.role], passkeyWords(person), onlyWords(person)].filter(Boolean).join(' · ')));
  if (person.id === self) titles.append(make('span', 'record-badge', 'You'));
  const where = signInsOf(person.id);
  if (remoteEnabled) titles.append(make('p', 'server-access', person.role === 'auditor' ? 'Signs in to no server' : where.length ? `Signs in to ${where.map(account => `${whereWords(account)} as ${account.username}`).join(', ')}` : 'No servers yet'));
  const state = make('span', 'pill person-state', stateWords[person.state]); state.dataset.state = person.state;
  const actions = make('div', 'record-actions'); actions.append(pageLink(`/users/${person.id}`, 'Open', 'button-link secondary'));
  row.append(tile, titles, state, actions);
  return row;
}
async function loadUsers() {
  if (remoteEnabled) await loadServerList();
  await loadPeople();
  $('people').replaceChildren(...[...people.values()].map(personRow));
}
// One person's own page: where they sign in, and their access to Keybash.
function paintPerson(person) {
  $('person-card').replaceChildren(); $('person-access').replaceChildren(); $('give-access').hidden = true;
  if (!person) { $('heading').textContent = 'Person not found'; $('lead').textContent = 'They were deleted, or the address is wrong.'; return; }
  $('heading').textContent = person.username; document.title = `Keybash · ${person.username}`; $('topbar-page').textContent = person.username;
  $('lead').textContent = `${roleWords[person.role]} · ${stateWords[person.state]}`;
  const card = make('article', 'record person person-detail'); card.dataset.person = person.id;
  const tile = make('span', 'record-icon', person.username[0]); tile.setAttribute('aria-hidden', 'true');
  const titles = make('div', 'record-titles');
  titles.append(make('h2', 'record-name', 'Access to Keybash'), make('p', 'record-meta', person.id === self ? `This is you: your own password${passkeysOffered ? ', phone and passkeys' : ' and phone'} are on Your account.` : person.passkeysOnly ? `Their own passkeys only: ${passkeyWords(person)}. Their password and phone authenticator do not sign them in.` : `Their own password and phone authenticator${person.passkeys ? `, and ${passkeyWords(person)}` : ''}.`));
  const state = make('span', 'pill person-state', stateWords[person.state]); state.dataset.state = person.state;
  const actions = make('div', 'record-actions');
  card.append(tile, titles, state, actions);
  if (person.id !== self) {
    const record = { id: person.id, name: person.username };
    buttonIn(actions, 'Change role', 'secondary', () => openRole(person));
    if (person.state === 'blocked') buttonIn(actions, 'Unblock', 'ghost', () => { void run(async () => { await request(`/api/users/${person.id}/unblock`, 'POST', {}); await loadPersonPage(person.id); notice(`${person.username} can sign in again.`); }); });
    else buttonIn(actions, 'Block', 'ghost', () => askConfirm('block', record));
    if (['invited', 'expired'].includes(person.state)) buttonIn(actions, 'New code', 'ghost', () => askConfirm('newcode', record));
    else buttonIn(actions, 'Reset access…', 'ghost', () => openReset(person));
    buttonIn(actions, 'Delete', 'ghost destructive', () => askConfirm('person', record));
  }
  $('person-card').append(card);
  if (!remoteEnabled) return;
  if (person.role === 'auditor') { $('person-access').append(make('p', 'hint', 'Auditors see servers and who may use them, and sign in to none.')); return; }
  $('give-access').hidden = false;
  // One row per account (ADR 0018): where it is, and the name they sign in as.
  const where = signInsOf(person.id);
  for (const account of where) {
    const servers = placesOf(account), one = servers.length === 1 ? servers[0] : null;
    const item = make('article', 'record access-item'); item.dataset.account = account.id;
    const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
    name.append(pageLink(one ? `/servers/${one.id}` : `/accounts/${account.id}`, whereWords(account), 'record-link'));
    const meta = make('p', 'record-meta', 'as '); meta.append(pageLink(`/accounts/${account.id}`, account.username, 'account-link'), ` · ${account.kind === 'password' ? 'password' : 'key'} kept by Keybash`);
    titles.append(name, meta);
    // Blocked here, or until when (ADR 0016), beside the account it is on.
    const term = termOf(account, person.id);
    if (term.blocked || term.until) { const tag = chipTerm(term); tag.dataset.term = term.blocked ? 'blocked' : term.until - Math.floor(Date.now() / 1000) < soon ? 'soon' : 'until'; name.append(tag); }
    const actions = make('div', 'record-actions');
    buttonIn(actions, 'Access…', 'secondary', () => openTerm(account, person.id));
    buttonIn(actions, 'Take off', 'ghost destructive', () => askConfirm('revoke', { id: account.id, name: `${person.username} as ${account.username} on ${whereWords(account)}`, person: person.id }));
    item.append(one ? serverTile(one) : kindTile(account), titles, actions);
    $('person-access').append(item);
  }
  if (!where.length) {
    const start = make('button', '', 'Give access'); start.type = 'button'; start.addEventListener('click', () => openGive(person));
    $('person-access').append(emptyState('No servers yet', `${person.username} signs in to no server. Give them an account on one.`, 'terminal', start));
  }
}
async function loadPersonPage(id) {
  if (remoteEnabled) await loadServerList(); else await loadPeople();
  paintPerson(people.get(id));
}
// Giving access from a person's page: a server, then one of its accounts.
let givePerson = null;
function paintGive() {
  const server = serverById($('give-server').value), person = givePerson;
  const legend = make('legend', '', 'Account on the server');
  const choices = (server?.accounts ?? []).map((account, i) => {
    const label = make('label', 'role-option'), input = make('input'); input.type = 'radio'; input.name = 'give-account'; input.value = account.id;
    const on = account.people.includes(person.id), open = a => !a.people.includes(person.id);
    input.disabled = on; input.checked = open(account) && !$('give-accounts').querySelector('input:checked:not(:disabled)') && i === server.accounts.findIndex(open);
    const others = account.servers.length - 1;
    const text = make('span', 'role-text'); text.append(make('strong', '', account.username), make('span', '', on ? `${person.username} is on it already` :
      `${kindName(account)} kept by Keybash${others ? ` · also on ${others === 1 ? '1 other server' : `${others} other servers`}` : ''}${account.needs_approval.length ? ' · has a rule' : ''}`));
    label.append(input, text); return label;
  });
  $('give-accounts').replaceChildren(legend, ...choices);
  const none = !server?.accounts.length;
  $('give-none').hidden = !none; $('give-accounts').hidden = none;
  if (none && server) $('give-none').replaceChildren(`${server.name} has no account yet. Add one on `, pageLink(`/servers/${server.id}`, 'its page', ''), '.');
  $('give-submit').disabled = !choices.some(label => label.querySelector('input:not(:disabled)'));
  paintGiveMode(true);
}
// How they connect (ADR 0019): on an account with a rule, Needs approval
// unless the administrator changes it.
function paintGiveMode(fresh = false) {
  const account = accountById($('give-accounts').querySelector('input:checked:not(:disabled)')?.value);
  $('give-mode').hidden = !account;
  if (!account) return;
  if (fresh || !$('give-mode').querySelector('input:checked')) $('give-mode').querySelector(`input[value="${account.needs_approval.length ? 'yes' : 'no'}"]`).checked = true;
}
$('give-accounts')?.addEventListener('change', () => paintGiveMode(true));
function openGive(person) {
  if (busy) return;
  givePerson = person; dialogNotice('');
  $('give-title').textContent = `Give ${person.username} access`;
  $('give-server').replaceChildren(...serverList.map(server => { const option = make('option', '', `${server.name} · ${kindWords(server.protocol)}`); option.value = server.id; return option; }));
  paintGive(); $('give-dialog').showModal(); $('give-server').focus();
}
$('give-server')?.addEventListener('change', paintGive);
$('give-access')?.addEventListener('click', () => { const person = people.get(route.id); if (person) openGive(person); });
$('give-cancel')?.addEventListener('click', () => $('give-dialog').close());
$('give-dialog')?.addEventListener('close', () => { givePerson = null; });
bind('give-form', async () => {
  const person = givePerson, server = serverById($('give-server').value), account = accountById($('give-accounts').querySelector('input:checked:not(:disabled)')?.value);
  if (!person || !server || !account) return;
  const gated = $('give-mode').querySelector('input:checked')?.value === 'yes';
  await request(`/api/accounts/${account.id}/grant`, 'POST', { person: person.id, needs_approval: gated ? 'yes' : 'no' });
  $('give-dialog').close(); await loadPersonPage(person.id);
  const count = account.servers.length, where = count > 1 ? ` as ${account.username} to its ${count} servers` : ` to ${server.name}`;
  notice(gated ? `${person.username} is on ${account.username} and asks for access${where} each time.` : `${person.username} can connect${where} now.`);
});

// ── One sheet asks before anything is deleted or taken away ─────────────
const confirmKinds = {
  person: { title: 'Delete this person?', hint: 'Their account goes, they are taken off every server account, and they are signed out at once. This cannot be undone.', path: x => `/api/users/${x.id}` },
  block: { title: 'Block this person?', hint: 'They are signed out at once and cannot sign in until you unblock them. Their servers stay.', path: x => `/api/users/${x.id}/block`, method: 'POST', word: 'Block' },
  newcode: { title: 'Make a new invite code?', hint: 'The earlier code stops working at once. You get a new one to give them.', path: x => `/api/users/${x.id}/reset`, method: 'POST', word: 'Make new code' },
  server: { title: 'Remove this server?', hint: 'Open sessions to it end at once, and its accounts come off it. An account on no other server goes with it: its key is destroyed or its password forgotten. Backups made before still hold them. This cannot be undone.', path: x => `/api/servers/${x.id}`, word: 'Remove' },
  account: { title: 'Remove this account?', hint: 'Nobody can sign in as it any more, and open sessions through it end at once. A key is destroyed: take its line off the server too. Backups made before still hold the key or password. This cannot be undone.', path: x => `/api/servers/${x.server}/accounts/${x.id}`, word: 'Remove' },
  takeoff: { title: 'Take this account off the server?', hint: 'Its sessions on this server end at once, and it stays on its other servers. For a key, take its line off this server too: a line left there would still accept the key.', path: x => `/api/servers/${x.server}/accounts/${x.id}`, word: 'Take off' },
  wholeaccount: { title: 'Remove this account?', hint: 'Nobody can sign in as it on any of its servers, and open sessions through it end at once. A key is destroyed: take its line off those servers too. Backups made before still hold the key or password. This cannot be undone.', path: x => `/api/accounts/${x.id}`, word: 'Remove' },
  endsession: { title: 'End this session?', hint: 'It closes at once, and their page says an administrator ended it. They can open it again: to keep them out, use End and block.', path: x => `/api/sessions/${x.id}/end`, method: 'POST', word: 'End session' },
  endblock: { title: 'End this session and block them?', hint: 'It closes at once, and they cannot connect through this account until you unblock them. They stay on it, marked blocked.', path: x => `/api/sessions/${x.id}/block`, method: 'POST', word: 'End and block' },
  folder: { title: 'Delete this folder?', hint: 'Its servers move out of it, to Other servers. They keep their accounts, and everyone keeps their access.', path: x => `/api/servers/folders/${x.id}`, word: 'Delete folder' },
  endrequest: { title: 'End this approved time now?', hint: 'Their sessions through the account end at once. They stay on it, and can ask again.', path: x => `/api/requests/${x.id}/end`, method: 'POST', word: 'End now' },
  norule: { title: 'Delete this rule?', hint: '', path: x => `/api/accounts/${x.id}/approval-lift`, method: 'POST', word: 'Delete rule' },
  revoke: { title: 'Take them off this account?', hint: 'Their open sessions through it end at once, on every server it is on. You can put them on again later.', path: x => `/api/accounts/${x.id}/revoke`, method: 'POST', body: x => ({ person: x.person }), word: 'Take off' },
  passkey: { title: 'Remove this passkey?', hint: 'It no longer signs you in. Your other sessions end now, as for a lost device; this one stays.', word: 'Remove' },
  telegramoff: { title: 'Turn off Telegram alerts?', hint: 'One last message says so there. Then nothing more is sent, and Keybash forgets the bot token. To set it up again, paste the token again.', word: 'Turn off' },
  certificaterequest: { title: 'Delete this request?', hint: 'Its private key goes with it, so a certificate your authority makes from it cannot be used here any more. The certificate in use stays.', word: 'Delete' },
  mailoff: { title: 'Turn off e-mail alerts?', hint: 'One last message says so there. Then nothing more is sent, and Keybash forgets the mail password. To set it up again, type the password again.', word: 'Turn off' },
};
function askConfirm(kind, record) {
  pendingDelete = { kind, ...record };
  $('delete-title').textContent = confirmKinds[kind].title; $('delete-hint').textContent = confirmKinds[kind].hint; $('delete-name').textContent = record.name;
  // Deleting a rule lets everyone on it connect directly (ADR 0019): the
  // sheet names them, as a warning, and says how to keep them out instead.
  const lift = $('delete-lift');
  lift.hidden = kind !== 'norule' || !record.names?.length;
  if (!lift.hidden) {
    const says = make('span', 'waits-text');
    says.append(make('strong', '', nameList(record.names, 4)), ` will connect to ${record.name} directly, without asking. To keep ${record.names.length === 1 ? 'them' : 'any of them'} out, take them off it instead.`);
    lift.replaceChildren(glyph('alert', 'waits-glyph'), says);
    $('delete-hint').textContent = 'They stay on the account. Requests waiting for it can no longer be approved, and an approved time running now ends.';
  }
  $('confirm-delete').textContent = confirmKinds[kind].word ?? 'Delete';
  $('delete-dialog').showModal();
}
click('confirm-delete', async () => {
  const pending = pendingDelete ?? {}; pendingDelete = null; $('delete-dialog').close();
  const kind = confirmKinds[pending.kind];
  // A passkey is named by its credential ID, not by one of Keybash's own.
  if (pending.kind === 'passkey') {
    if (!passkeyValueOK(pending.id, 1023)) return;
    // The server issued this session again, with a new CSRF token: the page
    // reads it, then the list.
    try { await request('/api/passkeys/remove', 'POST', { id: pending.id }); }
    catch (error) { throw error.status === 409 ? Object.assign(new Error('kept'), { status: 'passkeys-kept' }) : error; }
    await loadAccount();
    notice(`Removed ${pending.name}. Your other sessions have ended.`);
    return;
  }
  // A channel is named by its word; turning it off forgets its secret.
  if (pending.kind === 'telegramoff' || pending.kind === 'mailoff') {
    const channel = pending.kind === 'telegramoff' ? 'telegram' : 'mail';
    await request('/api/alerts/off', 'POST', { channel });
    await loadAlerts();
    notice(channel === 'telegram' ? 'Telegram alerts are off, and the bot token is forgotten.' : 'E-mail alerts are off, and the mail password is forgotten.');
    return;
  }
  if (pending.kind === 'certificaterequest') {
    // Deleted meanwhile, as by another administrator, is not an error.
    try { await request('/api/certificate/forget', 'POST', {}); } catch (error) { if (error.status !== 409) throw error; }
    await loadCertificate();
    notice('The request and its private key are deleted.');
    return;
  }
  if (!kind || !idOK(pending.id) || ['account', 'takeoff'].includes(pending.kind) && !idOK(pending.server) || pending.kind === 'revoke' && !idOK(pending.person)) return;
  if (pending.kind === 'endsession' || pending.kind === 'endblock') {
    // A session that ended while the sheet was open is not an error.
    try { await request(kind.path(pending), 'POST', {}); notice(pending.kind === 'endblock' ? `Ended and blocked: ${pending.name}.` : `Ended: ${pending.name}.`); }
    catch (error) { if (error?.status !== 404) throw error; notice('That session had already ended.'); }
    await loadSessions();
    return;
  }
  if (pending.kind === 'norule') {
    // Each person comes to connect directly, each change on its own; one
    // taken off or changed meanwhile is not an error.
    for (const person of (pending.people ?? []).filter(idOK)) {
      try { await request(kind.path(pending), 'POST', { person }); } catch (error) { if (![404, 409].includes(error?.status)) throw error; }
    }
    await refreshPage(); notice(`Deleted the rule for ${pending.name}: everyone on it connects directly.`);
    return;
  }
  if (pending.kind === 'endrequest') {
    // Access that ended or changed meanwhile is not an error.
    try { await request(kind.path(pending), 'POST', {}); notice(`Ended: ${pending.name}. They stay on the account and can ask again.`); }
    catch (error) { if (![404, 409].includes(error?.status)) throw error; notice('That approved time had ended or changed meanwhile.'); }
    await loadRequests();
    return;
  }
  const reply = await request(kind.path(pending), kind.method ?? 'DELETE', kind.body ? kind.body(pending) : {});
  if (pending.kind === 'server') { await go('/servers'); notice(`${pending.name} was removed.`); }
  else if (pending.kind === 'account') { await refreshPage(); notice(`${pending.name} was removed.`); }
  else if (pending.kind === 'takeoff' || pending.kind === 'revoke') { await refreshPage(); notice(`Taken off: ${pending.name}.`); }
  else if (pending.kind === 'wholeaccount') { await go('/accounts'); notice(`${pending.name} was removed.`); }
  else if (pending.kind === 'folder') { await loadServers(); notice(`Deleted ${pending.name}. Its servers are under Other servers now.`); }
  else if (pending.kind === 'person') { await go('/users'); notice(`${pending.name} was deleted.`); }
  else {
    await reloadPersonOrList(pending.id);
    if (pending.kind === 'newcode') showCode(reply?.code, pending.name, pending.kind);
    notice(pending.kind === 'block' ? `${pending.name} is blocked and signed out.` : `${pending.name} has a new invite code.`);
  }
});
$('cancel-delete')?.addEventListener('click', () => $('delete-dialog').close());
$('delete-dialog')?.addEventListener('close', () => { pendingDelete = null; });
async function reloadPersonOrList(id) { if (route.name === 'person') await loadPersonPage(id); else await loadUsers(); }

// ── Installation ─────────────────────────────────────────────────────────
// What this copy runs and serves comes from the server; the commands on the
// page are fixed text, the same for every installation.
// ── Activity: the record of who did what, where and when (ADR 0012) ─────
// Every entry is one sentence built here from fixed words; names and paths
// are written as text. An entry of a kind this page does not know is shown
// by its kind's word alone.
const activityKinds = new Set(['first-admin', 'signed-in', 'sign-in-refused', 'confirmed', 'confirm-refused', 'signed-out', 'invite-taken', 'reset-taken',
  'phone-set', 'phone-replaced', 'password-changed', 'recovery-renewed', 'passkey-added', 'passkey-removed', 'passkey-counter', 'passkeys-only-on', 'passkeys-only-off', 'person-invited', 'role-changed', 'person-blocked', 'person-unblocked', 'phone-reset',
  'password-reset', 'person-restarted', 'person-deleted', 'mode-chosen', 'mode-changed', 'server-added', 'server-renamed', 'server-picture', 'server-files', 'server-identity', 'server-address', 'server-removed', 'server-certificate-changed', 'server-certificate-ended',
  'account-added', 'account-person-added', 'account-person-removed', 'account-password', 'account-key-made', 'account-key-dropped', 'account-key-switched', 'account-kind-password',
  'account-key-used', 'account-removed', 'account-put-on', 'account-taken-off', 'account-proof-wrong', 'access-blocked', 'access-unblocked', 'access-until', 'access-expired', 'server-folder-made', 'server-folder-renamed', 'server-folder-removed', 'server-moved', 'session-started', 'session-ended', 'session-stopped', 'file-downloaded', 'file-uploaded', 'file-replaced', 'folder-made', 'renamed',
  'file-deleted', 'folder-deleted', 'files-not-listed', 'command', 'commands-not-shown', 'console-account-added', 'console-account-recovered', 'console-setup-code', 'restored', 'keybash-started', 'keybash-stopped', 'record-trimmed', 'record-limit', 'record-broken',
  'updates-daily', 'release-unverified', 'release-newer', 'web-certificate-taken', 'web-certificate-refused', 'web-certificate-ends', 'web-certificate-ended', 'web-certificate-undone', 'web-certificate-asked', 'web-certificate-dropped', 'web-certificate-replaced', 'backup-made', 'backup-failed', 'backup-downloaded', 'backups-changed', 'may-ask-added', 'may-ask-removed', 'approver-added', 'approver-removed',
  'approval-required', 'approval-lifted', 'approved-time-ended',
  'longest-changed', 'access-requested', 'request-withdrawn', 'request-approved', 'request-denied', 'request-expired', 'request-ended',
  'two-admins-on', 'two-admins-off', 'change-asked', 'change-denied', 'change-withdrawn', 'change-expired', 'console-two-admins-off',
  'alerts-channel-set', 'alerts-channel-off', 'alerts-groups', 'alerts-test']);
const textOK = (value, limit) => value === undefined || typeof value === 'string' && value.length <= limit;
const activityOK = e => typeof e === 'object' && e !== null && Number.isSafeInteger(e.seq) && e.seq > 0 && Number.isSafeInteger(e.time) && e.time > 0 &&
  typeof e.kind === 'string' && e.kind.length <= 40 && ['actor', 'person', 'server', 'account'].every(key => e[key] === undefined || idOK(e[key])) &&
  ['actor_name', 'person_name', 'server_name', 'account_name'].every(key => textOK(e[key], 160)) && textOK(e.source, 64) &&
  // At most as many details as any kind may carry: ten, for a change an
  // earlier version asked another administrator to approve (ADR 0019).
  (e.detail === undefined || typeof e.detail === 'object' && e.detail !== null && Object.entries(e.detail).length <= 10 &&
    Object.entries(e.detail).every(([key, value]) => typeof key === 'string' && key.length <= 16 && textOK(value, 4096)));
const nameListOK = list => Array.isArray(list) && list.length <= 4096 && list.every(item => idOK(item?.id) && typeof item.name === 'string' && item.name.length >= 1 && item.name.length <= 160);
const activityPageOK = data => typeof data === 'object' && data !== null && Array.isArray(data.entries) && data.entries.length <= 50 && data.entries.every(activityOK) &&
  typeof data.more === 'string' && /^(|[0-9]{1,19})$/.test(data.more) && typeof data.broken === 'boolean' && (data.at === undefined || /^[0-9]{1,19}$/.test(data.at)) &&
  nameListOK(data.people) && nameListOK(data.servers);
const sessionWords = { terminal: 'a terminal', desktop: 'a desktop', files: 'Files' };
const roleNames = { user: 'a user', approver: 'an approver', admin: 'an administrator', auditor: 'an auditor' };
const filesWordsLong = { off: 'off', download: 'download only', both: 'upload and download' };
const endWords = {
  closed: '', idle: ', when Keybash signed them out after 15 minutes without use', expired: ', at the end of their 8-hour sign-in',
  'signed-out': ', when they were signed out', 'access-changed': ', because the server or their access changed', credentials: ': the server refused the password',
  key: ': the server refused the key', account: ': the server refused the account', 'taken-over': ': another connection took it over',
  'remote-ended': ': the remote computer ended it', unreachable: ': the server could not be reached', 'not-started': ': Keybash itself could not start it', 'not-responding': ': the remote side stopped responding',
  refused: ': the server sent something Keybash does not accept', unrecorded: ': Keybash could not write its record', 'identity-changed': ': the server showed another identity than the approved one', 'admin-ended': ', when an administrator ended it', 'connection-lost': ': the connection to their browser was lost',
  blocked: ', when an administrator blocked them on it', 'access-ended': ', when their access ended at the time set',
};
const outcomeWords = { cancelled: 'cancelled', exists: 'refused: the name is taken', missing: 'refused: it is not there', denied: 'refused: the server account may not', 'not-empty': 'refused: the folder is not empty', 'too-large': 'refused: too large', 'not-allowed': 'refused: the server allows downloads only', failed: 'failed', 'not-kept': 'refused: the new file would not have had the old one’s permissions', 'in-part': 'done in part: a file is left there under a name that begins with .keybash-',
  unfinished: 'cut off: the session ended', unknown: 'no answer came before the session ended: it may have been done' };
function duration(seconds) {
  const s = Number(seconds);
  if (!Number.isSafeInteger(s) || s < 0) return '';
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}
function bytesWord(size) {
  const n = Number(size);
  if (!Number.isSafeInteger(n) || n < 0) return '';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB']; let value = n / 1024, unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}
// sentence returns the entry as parts: strings, and names to set in bold.
// With one server chosen, its name would be on every line, so it is left out:
// a line about the server itself says "this server", and a line about one of
// its accounts names the account alone. The page says which server it shows.
function sentence(e, oneServer = false) {
  // A change another administrator approved, while an earlier version had Two
  // administrators, is recorded as itself, by them, naming who asked for it.
  if (typeof e.detail?.asked === 'string' && e.detail.asked) {
    const { asked, ...rest } = e.detail;
    return [...sentence({ ...e, detail: rest }, oneServer), ', approving ', { b: asked }, '’s change'];
  }
  const d = e.detail ?? {}, who = { b: e.actor_name || 'someone' }, person = { b: e.person_name || 'someone' };
  const server = oneServer ? 'this server' : { b: e.server_name || 'a server' };
  // An account on more than one server (ADR 0018) is named with how many
  // its change reached, and one on a single server with that server.
  const account = { b: e.account_name || 'an account' }, reach = Number(d.servers) > 1 ? ` (on ${Number(d.servers)} servers)` : '';
  const at = e.account_name ? (reach ? [account, reach] : oneServer || !e.server ? [account] : [account, ' on ', server]) : [server];
  // Where a file was moved or changed: nothing more to say with one server.
  const on = word => oneServer ? [] : [word, server];
  const recovery = d.factor === 'recovery' ? ' with a recovery code' : '';
  // A passkey is named by what its person called it (ADR 0022).
  const passkey = { b: d.passkey || 'a passkey' };
  const path = { code: d.path ?? '' }, size = d.size ? ` (${bytesWord(d.size)})` : '';
  const out = (d.outcome && d.outcome !== 'done' ? ` (${outcomeWords[d.outcome] ?? d.outcome})` : '') + (d.cut ? ' (shortened: too long to keep whole)' : '');
  switch (e.kind) {
    case 'first-admin': return [who, ' set up Keybash and became its first administrator'];
    case 'signed-in': return d.factor === 'passkey' ? [who, ' signed in with the passkey ', passkey] : [who, ` signed in${recovery}`];
    case 'sign-in-refused': {
      const n = Number(d.count) || 1, times = n === 1 ? 'once' : `${n} times`;
      if (d.step === 'code') return ['A wrong authenticator code for ', who, ` (${times})`];
      // The right password, and five wrong codes in a row or more: someone may
      // know it (ADR 0033).
      if (d.step === 'code-wait') return ['Five wrong authenticator codes or more in a row for ', who, ` (${times}): the next one has to wait, and someone may know the password`];
      if (d.step === 'reset') return ['A password reset for ', who, ` was refused (${times})`];
      // The right password, refused: someone knows it.
      if (d.step === 'passkeys-only') return ['The right password for ', who, ` was refused, since they use Passkeys only (${times}): someone knows it`];
      if (d.step === 'passkey') return e.actor ? ['A passkey sign-in for ', who, ` was refused (${times})`] : [`A sign-in with a passkey that is nobody’s (${times})`];
      return e.actor ? ['A wrong password for ', who, ` (${times})`] : [`A sign-in with a name that is no account (${times})`];
    }
    case 'confirmed': return d.factor === 'passkey' ? [who, ' confirmed a change with the passkey ', passkey] : [who, ` confirmed a change with their authenticator${recovery}`];
    case 'confirm-refused': return d.factor === 'passkey' ? ['A passkey confirmation for ', who, ' was refused'] : ['A wrong confirmation code for ', who];
    case 'signed-out': return d.why === 'idle' ? [who, ' was signed out after 15 minutes without use'] : d.why === 'expired' ? [who, ' was signed out at the end of their 8-hour sign-in'] : [who, ' signed out'];
    case 'invite-taken': return [who, ' took up their invitation and chose a password'];
    case 'reset-taken': return [who, ' set a new password with a reset code'];
    case 'phone-set': return [who, ' set up their authenticator'];
    case 'phone-replaced': return [who, ' replaced their authenticator'];
    case 'password-changed': return [who, ' changed their password'];
    case 'recovery-renewed': return [who, ' made new recovery codes'];
    case 'passkey-added': return [who, ' added the passkey ', passkey];
    case 'passkey-removed': return [who, ' removed the passkey ', passkey];
    case 'passkey-counter': return ['The passkey ', passkey, ' of ', who, ' was refused: its counter went back, which suggests a copy'];
    case 'passkeys-only-on': return [who, ' turned on Passkeys only: only their passkeys sign them in'];
    case 'passkeys-only-off': return [who, ' turned off Passkeys only: their password and authenticator sign them in again'];
    case 'person-invited': return [who, ' invited ', person, ` as ${roleNames[d.role] ?? d.role ?? 'a user'}`];
    case 'role-changed': return [who, ' made ', person, ` ${roleNames[d.role] ?? d.role ?? ''}`];
    case 'person-blocked': return [who, ' blocked ', person];
    case 'person-unblocked': return [who, ' unblocked ', person];
    case 'phone-reset': return [who, ' reset the authenticator of ', person];
    case 'password-reset': return [who, ' gave ', person, ' a password reset code'];
    case 'person-restarted': return [who, ' started ', person, ' over with a new invitation'];
    case 'person-deleted': return [who, ' deleted ', person];
    // Who this Keybash is for (ADR 0021); a move with no actor came from a
    // person added at the server's console.
    case 'mode-chosen': return [who, ' chose who uses Keybash: ', { b: d.to === 'personal' ? 'just me' : 'a team' }];
    case 'mode-changed': return e.actor ? [who, ' changed who uses Keybash to ', { b: d.to === 'personal' ? 'just me' : 'a team' }] :
      ['A person added on the server’s console changed who uses Keybash to ', { b: 'a team' }];
    case 'server-added': return [who, ' added ', server, ` (${d.protocol === 'rdp' ? 'desktop' : 'terminal'} at ${d.address ?? '?'})`, ...(d.folder ? [' into the folder ', { b: d.folder }] : []), d.unchecked ? ', without checking it on its own screen' : ''];
    case 'server-renamed': return [who, ' renamed ', server, ' to ', { b: d.to ?? '' }];
    case 'server-picture': return [who, ' set what runs on ', server, `: ${systems[d.system]?.title ?? 'none'}`];
    case 'server-files': return [who, ' set file transfer on ', server, ` to ${filesWordsLong[d.files] ?? d.files}`];
    case 'server-identity': return [who, ' accepted a new identity for ', server];
    case 'server-certificate-changed': return [oneServer ? 'This server' : server, ' shows a different certificate than the one accepted: nobody can connect to it until an administrator checks it'];
    case 'server-certificate-ended': return ['The certificate of ', server, ` ended on ${dayOf(Number(d.until) || 0)}: nobody can connect to it until it has a new one`];
    case 'server-address': return [who, ' moved ', server, ' from ', { b: d.from ?? '?' }, ' to ', { b: d.to ?? '?' }, d.fingerprint ? `, with a new identity${d.unchecked ? ' not checked on its own screen' : ''}` : ''];
    case 'server-removed': return [who, ' removed ', server];
    case 'account-added': return [who, ' added the account ', ...at, d.kind === 'password' ? ' with a password' : ' with a key made by Keybash'];
    case 'account-person-added': return [who, ' put ', person, ' on ', ...at];
    case 'account-person-removed': return [who, ' took ', person, ' off ', ...at];
    case 'account-password': return [who, ' replaced the password of ', ...at];
    // A key made to replace a password says so (ADR 0018).
    case 'account-key-made': return d.from === 'password' ? [who, ' made a key to replace the password of ', ...at] : [who, ' made a new key for ', ...at];
    case 'account-key-dropped': return d.from === 'password' ? [who, ' dropped the waiting key of ', ...at, ', which keeps its password'] : [who, ' dropped the waiting new key of ', ...at];
    case 'account-key-switched': return d.from === 'password' ? [who, ' switched ', ...at, ' from its password to a key'] : [who, ' switched ', ...at, ' to its new key'];
    case 'account-kind-password': return [who, ' switched ', ...at, ' from its key to a password'];
    case 'account-key-used': return ['The key of ', ...at, ' opened its first session'];
    case 'account-removed': return [who, ' removed the account ', ...at];
    case 'account-put-on': return [who, ' put the account ', account, ' on ', server];
    case 'account-taken-off': return [who, ' took the account ', account, ' off ', server];
    case 'account-proof-wrong': return [who, ' typed a wrong password to put the account ', account, ' on more servers'];
    // A person's term on an account (ADR 0016). The end passing has no actor:
    // the gateway took them off at the moment set.
    case 'access-blocked': return [who, ' blocked ', person, ' on ', ...at];
    case 'access-unblocked': return [who, ' unblocked ', person, ' on ', ...at];
    case 'access-until': return Number(d.until) > 0 ? [who, ' let ', person, ' use ', ...at, ` until ${momentWords(Number(d.until))}`] : [who, ' removed the end of ', person, '’s access to ', ...at];
    case 'access-expired': return [person, '’s access to ', ...at, ` ended${Number(d.until) > 0 ? ` at ${momentWords(Number(d.until))}` : ''}, as set`];
    // Server folders (ADR 0017): they arrange the pages and grant nothing.
    case 'server-folder-made': return [who, ' made the folder ', { b: d.name ?? '' }];
    case 'server-folder-renamed': return [who, ' renamed the folder ', { b: d.name ?? '' }, ' to ', { b: d.to ?? '' }];
    case 'server-folder-removed': return [who, ' deleted the folder ', { b: d.name ?? '' }, ': its servers moved out of it'];
    case 'server-moved': return d.to ? [who, ' moved ', server, ' into the folder ', { b: d.to }] : [who, ' moved ', server, ' out of its folder'];
    case 'session-started': return [who, ` opened ${sessionWords[d.session] ?? 'a session'} on `, ...at, d.mode === 'download' ? ' (download only)' : ''];
    case 'session-ended': return [who, `’s ${d.session === 'files' ? 'Files page' : d.session ?? 'session'} on `, ...at, ` ended after ${duration(d.seconds)}${endWords[d.why] ?? ''}`];
    case 'session-stopped': return [who, ' ended ', person, `’s ${d.session === 'files' ? 'Files page' : d.session ?? 'session'} on `, ...at];
    case 'file-downloaded': return [who, ' downloaded ', path, size, ...on(' from '), out];
    case 'file-uploaded': return [who, ' uploaded ', path, size, ...on(' to '), out];
    case 'file-replaced': return [who, ' replaced ', path, size, ...on(' on '), out];
    case 'folder-made': return [who, ' made the folder ', path, ...on(' on '), out];
    case 'renamed': return [who, ' renamed ', path, ' to ', { code: d.to ?? '' }, ...on(' on '), out];
    case 'file-deleted': return [who, ' deleted ', path, ...on(' on '), out];
    case 'folder-deleted': return [who, ' deleted the folder ', path, ...on(' on '), out];
    case 'command': {
      const above = Number(d.above) || 0;
      return [who, ' typed ', { code: d.line ?? '', lines: true }, ' on ', ...at,
        d.late ? ' (read once the shell had taken it)' : '',
        d.unsure ? ' (perhaps not whole: the screen had not shown it all yet)' : '',
        above ? ` (${above === 1 ? 'one more line of it was' : `${above} more lines of it were`} not on the screen)` : '',
        d.cut ? ' (shortened: too long to keep whole)' : ''];
    }
    case 'commands-not-shown': {
      const n = Number(d.count) || 0, times = n === 1 ? 'once' : `${n} times`;
      if (d.why === 'full-screen') return [who, ` pressed Enter ${times} in a full-screen program on `, ...at, ': those lines are not recorded'];
      if (d.why === 'not-on-screen') return [who, ` pressed Enter ${times} on `, ...at, ' where the screen showed nothing'];
      if (d.why === 'no-enter') return [who, ` pasted ${n === 1 ? 'a line' : `${n} lines`} on `, ...at, ' and pressed no Enter after'];
      return [who, ` typed ${n === 1 ? 'one more line' : `${n} more lines`} on `, ...at, ': past their share of this record, lines are counted, not listed'];
    }
    case 'files-not-listed': {
      const n = key => Number(d[key]) || 0, all = n('count'), some = (k, one, more) => k ? [k === 1 ? `one ${one}` : `${k} ${more}`] : [];
      const kinds = [...some(n('downloads'), 'download', 'downloads'), ...some(n('uploads'), 'upload', 'uploads'), ...some(all - n('downloads') - n('uploads'), 'other change', 'other changes')];
      const more = [...kinds, ...(d.size ? [`${bytesWord(d.size)} in all`] : []), ...(n('failed') ? [`${n('failed')} failed or refused`] : [])];
      return [who, ` did ${all === 1 ? 'one more thing' : `${all} more things`} with files on `, ...at, ` (${more.join(', ')}): past their share of this record, such things are counted, not listed`];
    }
    case 'console-account-added': return ['On the server’s console, the account ', person, ' was added'];
    case 'console-account-recovered': return ['On the server’s console, ', person, `’s password was replaced${(d.what ?? '').includes('phone') ? ' and their authenticator reset' : ''}${(d.what ?? '').includes('admin') ? ', and they were made an administrator' : ''}`];
    case 'console-setup-code': return ['On the server’s console, a new setup code was made'];
    case 'restored': return ['Keybash was restored from a backup'];
    case 'keybash-started': return [`Keybash started${d.after ? '. It was cut off before, by a power cut or a crash: the sessions that were open then have no end in this record' : ''}`];
    case 'keybash-stopped': {
      const n = Number(d.sessions) || 0;
      return [`Keybash was stopped, and with it every open session${n ? `. ${n === 1 ? 'One of them has' : `${n} of them have`} no end in this record` : ''}`];
    }
    case 'record-trimmed': {
      const what = { work: 'older entries about files and command lines', refused: 'older refused sign-ins' }[d.of] ?? 'older entries';
      // Blocks that did not read, whose entries nobody can count.
      const n = Number(d.unread) || 0, unread = n ? `. ${n === 1 ? 'A piece of it that does not read left' : `${n} pieces of it that do not read left`} too, with entries nobody can count` : '';
      if (d.count === '0') return [`A piece of the record that does not read, with entries nobody can count, left it among ${what}: it keeps a year and about 90,000 entries`];
      return [`${d.count ?? 'Some'} ${what}, up to ${d.until ? dateText(new Date(Number(d.until) * 1000), true) : 'then'}, left the record: it keeps a year and about 90,000 entries${d.young ? '. That is less than 30 days ago: much was recorded since' : ''}${unread}`];
    }
    case 'record-limit': return d.of === 'work' ? [who, ' filled their share of this record: what they do on servers is counted, not listed, until there is room again'] :
      [who, ' filled their share of this record: their changes and new sessions are refused until there is room again'];
    case 'record-broken': return [`Keybash found that this record is not whole: what was written ${{ work: 'about files and command lines ', refused: 'about refused sign-ins ' }[d.of] ?? ''}from number ${d.from ?? '?'} on does not follow what came before. Entries were taken out or changed outside Keybash, or a page of its file does not read`];
    case 'updates-daily': return d.to === 'on' ? [who, ' turned on the daily update check: once a day, Keybash asks GitHub whether a newer release exists'] : [who, ' turned off the daily update check'];
    case 'release-unverified': return [e.actor ? [who, ' checked for updates'] : 'The daily update check', ': the release list GitHub served does not verify with the release key. Do not update until a check verifies again'].flat();
    case 'release-newer': return ['The daily update check found a newer signed release, ', { code: d.release ?? '' }];
    case 'web-certificate-taken': return [`Keybash took a new certificate of its own from the server’s files; it ends on ${dayOf(Number(d.until) || 0)}`];
    case 'web-certificate-refused': return [`A new certificate for Keybash itself was not taken: ${certificateWhy[d.why] ?? 'it could not be used'}`];
    case 'web-certificate-ends': return [`Keybash’s own certificate ends on ${dayOf(Number(d.until) || 0)}: replace it before then`];
    case 'web-certificate-ended': return [`Keybash’s own certificate ended on ${dayOf(Number(d.until) || 0)}: browsers do not open Keybash until it is replaced`];
    case 'web-certificate-asked': return [who, ` made a request for a new certificate for Keybash itself, with ${d.key === 'ecdsa' ? 'an ECDSA' : 'an RSA'} key`];
    case 'web-certificate-dropped': return [who, ' deleted the request for a new certificate for Keybash itself, with its private key'];
    case 'web-certificate-replaced': return [who, ` gave Keybash a new certificate of its own, ${d.way === 'request' ? 'the answer to its request' : 'with its private key'}; it ends on ${dayOf(Number(d.until) || 0)}`];
    case 'web-certificate-undone': return ['The new certificate for Keybash itself did not stay: the browser it was given in did not take it within a minute, and the one from before is back'];
    case 'backup-made': {
      // How many older copies it replaces: they go once it is kept.
      const n = Number(d.replaces) || 0, replaces = n === 0 ? '' : n === 1 ? ', replacing the oldest copy' : `, replacing the ${n} oldest copies`;
      const damage = (d.blocks ? '; part of the Activity record is damaged and was copied as it is' : '') + (d.looks ? '; how some people’s pages look was damaged and left out' : '');
      return [...(e.actor ? [who, ' made a backup, '] : ['The schedule made a backup, ']), { code: d.copy ?? '' }, replaces + damage];
    }
    case 'backup-failed': return [...(e.actor ? [who, '’s backup failed: '] : ['A scheduled backup failed: ']), backupWhyShort[d.why] ?? 'it could not be made'];
    // Access on request (ADR 0019). A request nobody answered expires with no
    // actor; the reasons are as typed, in quotes.
    // Putting someone on who needs approval keeps its earlier kind; taking
    // someone off May ask is from before Needs approval (ADR 0019).
    case 'may-ask-added': return [who, ' put ', person, ' on ', ...at, ', needing approval'];
    case 'may-ask-removed': return [who, ' took ', person, ' off who may ask for ', ...at];
    case 'approval-required': return [who, ' made ', person, ' need approval for ', ...at];
    case 'approval-lifted': return [who, ' let ', person, ' connect directly to ', ...at];
    case 'approved-time-ended': return [person, '’s approved time on ', ...at, ' ended'];
    case 'approver-added': return [who, ' named ', person, ' an approver of ', ...at];
    case 'approver-removed': return [who, ' took ', person, ' off the approvers of ', ...at];
    case 'longest-changed': return [who, ' set the longest request for ', ...at, ` to ${timeWords[d.seconds] ?? '?'}`];
    case 'access-requested': return [who, ' asked for ', ...at, ` for ${timeWords[d.seconds] ?? '?'}${d.reason ? `: “${d.reason}”` : ''}`];
    case 'request-withdrawn': return [who, ' withdrew their request for ', ...at];
    case 'request-approved': return [who, ' approved ', person, '’s request for ', ...at, Number(d.until) > 0 ? `, until ${momentWords(Number(d.until))}` : ''];
    case 'request-denied': return [who, ' denied ', person, '’s request for ', ...at, d.reason ? `: “${d.reason}”` : ''];
    case 'request-expired': return d.why === 'lapsed' ? [person, '’s request for ', ...at, ' closed: it no longer applied when it was answered'] : [person, '’s request for ', ...at, ' expired: nobody answered it in 24 hours'];
    case 'request-ended': return [who, ' ended ', person, '’s approved time on ', ...at, ' early'];
    // Two administrators, which an earlier version had (ADR 0019): the
    // setting, and each change that waited. Still read from a record.
    case 'two-admins-on': return [who, ' turned on Two administrators: changes that give access or trust wait for another administrator'];
    case 'two-admins-off': return [who, ' turned off Two administrators'];
    case 'console-two-admins-off': return ['On the server’s console, Two administrators was turned off'];
    case 'change-asked': return [who, ' asked another administrator to ', ...changeLine(d.kind, d, person, at, server, true)];
    case 'change-denied': return [who, ' denied the change to ', ...changeLine(d.kind, d, person, at, server)];
    case 'change-withdrawn': return [who, ' withdrew their change to ', ...changeLine(d.kind, d, person, at, server)];
    case 'change-expired': return ['The change to ', ...changeLine(d.kind, d, person, at, server), d.why === 'lapsed' ? ' closed: it no longer applied when it was approved' : ' expired: no other administrator answered it in 24 hours'];
    case 'backup-downloaded': return [who, ' downloaded the backup ', { code: d.copy ?? '' }];
    case 'backups-changed': return d.every === 'off' ? [who, ' turned off scheduled backups'] : [who, ` set backups to every ${d.every === 'week' ? 'week' : 'day'}, keeping the newest ${d.keep ?? ''}`];
    // Alerts (ADR 0024): which channel, never where it sends.
    case 'alerts-channel-set': return [who, d.channel === 'mail' ? ' saved where e-mail alerts go' : ' saved where Telegram alerts go'];
    case 'alerts-channel-off': return [who, d.channel === 'mail' ? ' turned off e-mail alerts, and the mail password was forgotten' : ' turned off Telegram alerts, and the bot token was forgotten'];
    case 'alerts-groups': {
      const word = group => d[group] === 'off' ? 'off' : 'on';
      return [who, ` chose which alerts are sent: security ${word('security')}, requests ${word('requests')}, health ${word('health')}`];
    }
    case 'alerts-test': return [who, d.channel === 'mail' ? ' sent a test alert by e-mail' : ' sent a test alert by Telegram'];
  }
  return [e.kind];
}
// What a change that waited did, after "to" (an earlier version's Two
// administrators): the whole of it when asked, and enough to know it again.
function changeLine(kind, d, person, at, server, whole = false) {
  switch (kind) {
    case 'account-person-added': return ['put ', person, ' on ', ...at];
    case 'access-unblocked': return ['unblock ', person, ' on ', ...at];
    case 'access-until': return !whole ? ['change when ', person, '’s access to ', ...at, ' ends'] : Number(d.until) > 0 ? ['let ', person, ' use ', ...at, ` until ${momentWords(Number(d.until))}`] : ['remove the end of ', person, '’s access to ', ...at];
    case 'may-ask-added': return ['put ', person, ' on ', ...at, ', needing approval'];
    case 'approval-lifted': return ['let ', person, ' connect directly to ', ...at];
    case 'approver-added': return ['name ', person, ' an approver of ', ...at];
    case 'longest-changed': return whole ? ['set the longest request for ', ...at, ` to ${timeWords[d.seconds] ?? '?'}`] : ['change the longest request for ', ...at];
    case 'account-put-on': return whole && Number(d.adding) > 0 ? ['put ', ...at, Number(d.adding) === 1 ? ' on one more server' : ` on ${Number(d.adding)} more servers`] : ['put ', ...at, ' on more servers'];
    case 'person-invited': return whole ? ['invite ', { b: d.name ?? '' }, ` as ${roleNames[d.role] ?? 'a user'}`] : ['invite someone'];
    case 'role-changed': return whole ? ['make ', person, ` ${roleNames[d.role] ?? 'a user'}`] : ['change ', person, '’s role'];
    case 'person-blocked': return ['block ', person];
    case 'person-unblocked': return ['unblock ', person];
    case 'person-deleted': return ['delete ', person];
    case 'person-restarted': return ['start ', person, ' over with a new invitation'];
    case 'server-identity': return ['accept a new identity for ', server];
    case 'server-address': return whole ? ['move ', server, ' to ', { b: d.to ?? '?' }, ', with a new identity'] : ['move ', server, ' with a new identity'];
    case 'two-admins-off': return ['turn off Two administrators'];
  }
  return ['make a change'];
}
// Which kind of record in the database did not read, when Keybash says so
// (DamagedRecord).
const damagedWords = { file: 'a page of its file', state: 'its first record', person: 'a person’s record', name: 'the record of a username', server: 'a server’s record',
  account: 'the record of an account on a server', request: 'the record of a request for access', files: 'the record of a file operation', setting: 'the record of a setting' };
// Why a copy failed, as Activity says it in a line.
const backupWhyShort = { folder: 'the backup folder could not be used', room: 'not enough free disk space', write: 'the copy could not be written',
  check: 'the copy did not read back as it was written, so it was removed', store: 'the database could not be read whole', record: 'it could not be recorded, so the copy was removed',
  ...Object.fromEntries(Object.entries(damagedWords).map(([kind, words]) => [`store-${kind}`, `the database is damaged: ${words} does not read`])) };
const activityGroupOf = kind => /^(request|access-requested|may-ask|approv|longest|change-|two-admins)/.test(kind) ? 'requests' : kind.startsWith('command') ? 'commands' : kind.startsWith('session') ? 'session' : /^(file|folder|renamed)/.test(kind) ? 'files' : /^(server|account)/.test(kind) ? 'server' : kind.startsWith('access-') ? 'access'
  : /^(person|role|phone-reset|password-reset)/.test(kind) ? 'people' : /^(console|restored|record)/.test(kind) ? 'console' : /^(updates|release)/.test(kind) ? 'updates' : kind.startsWith('web-certificate') ? 'certificate'
  : kind.startsWith('backup') ? 'backups' : kind.startsWith('alerts-') ? 'alerts' : 'sign';
const activityIcons = {
  sign: ['M10 7.5 14.5 12 10 16.5', 'M14.5 12H4', 'M14 4h4.5A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5H14'],
  session: ['M4 5.5h16v11H4z', 'M8 20h8', 'M7.5 9.5l2 1.5-2 1.5'],
  files: ['M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z'],
  server: ['M4 4.5h16v6H4z', 'M4 13.5h16v6H4z', 'M8 7.5h.01', 'M8 16.5h.01'],
  // A person's term on an account (ADR 0016): blocked, or until a moment.
  access: ['M7 10.5h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2z', 'M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5', 'M12 14.5v2.5'],
  requests: ['M5 4.5h14A1.5 1.5 0 0 1 20.5 6v9.5A1.5 1.5 0 0 1 19 17h-7l-4.5 3.5V17H5a1.5 1.5 0 0 1-1.5-1.5V6A1.5 1.5 0 0 1 5 4.5z', 'M10 9a2 2 0 1 1 2.9 1.8c-.6.3-.9.7-.9 1.3', 'M12 14.6v.01'],
  people: ['M9 8.5a3.2 3.2 0 1 0 0 .01', 'M3.5 19c.8-3 3-4.6 5.5-4.6s4.7 1.6 5.5 4.6', 'M16 11.5h5M18.5 9v5'],
  console: ['M4 5h16v14H4z', 'M7.5 9l3 3-3 3', 'M12.5 15h4'],
  commands: ['M5 7l4.5 4.5L5 16', 'M11.5 17H19'],
  updates: ['M19.5 12a7.5 7.5 0 1 1-2.2-5.3', 'M19.5 4.5v4h-4'],
  certificate: ['M5 4.5h14A1.5 1.5 0 0 1 20.5 6v8.5A1.5 1.5 0 0 1 19 16H5a1.5 1.5 0 0 1-1.5-1.5V6A1.5 1.5 0 0 1 5 4.5z', 'M7 8.5h7M7 11.5h4', 'M16.5 11.8a2.7 2.7 0 1 0 0 5.4 2.7 2.7 0 0 0 0-5.4z', 'M15 16.9V21l1.5-1 1.5 1v-4.1'],
  backups: ['M4.7 4.5h14.6a1.2 1.2 0 0 1 1.2 1.2v2.1a1.2 1.2 0 0 1-1.2 1.2H4.7a1.2 1.2 0 0 1-1.2-1.2V5.7a1.2 1.2 0 0 1 1.2-1.2z', 'M5 9v9.5A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5V9', 'M10 13h4'],
  // A bell: an alert sent outside Keybash (ADR 0024).
  alerts: ['M6.5 16.5V11a5.5 5.5 0 0 1 11 0v5.5l1.5 2h-14z', 'M10 20.5a2.2 2.2 0 0 0 4 0'],
};
function activityIcon(group) {
  const svg = document.createElementNS(svgNS, 'svg');
  for (const [key, value] of [['viewBox', '0 0 24 24'], ['aria-hidden', 'true'], ['focusable', 'false'], ['class', 'activity-glyph']]) svg.setAttribute(key, value);
  for (const d of activityIcons[group]) { const path = document.createElementNS(svgNS, 'path'); path.setAttribute('d', d); svg.append(path); }
  return svg;
}
const activityDay = new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
const activityClock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
function dayTitle(date) {
  const today = new Date(), yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  if (date.toDateString() === today.toDateString()) return 'Today';
  if (date.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return activityDay.format(date);
}
const activityState = { more: '', lastDay: '', loaded: false };
// A hidden character in a path is shown as a visible mark, as on the Files
// page, so that one path cannot read as another.
function codeWithMarks(text, lines = false) {
  // Several pasted lines read best as a block of their own.
  const code = make('code', !lines ? '' : text.includes('\n') ? 'activity-lines activity-block' : 'activity-lines');
  code.append(withMarks(text, 'A hidden character', lines ? '\n' : ''));
  return code;
}
function activityRow(e, oneServer = false) {
  const when = new Date(e.time * 1000), day = when.toDateString();
  const items = [];
  if (day !== activityState.lastDay) {
    activityState.lastDay = day;
    items.push(make('li', 'activity-day', dayTitle(when)));
  }
  const li = make('li', 'activity-entry'), group = activityGroupOf(e.kind);
  li.dataset.group = group; li.dataset.kind = e.kind;
  if (e.kind === 'sign-in-refused' || e.kind === 'confirm-refused' || (e.detail?.outcome && e.detail.outcome !== 'done')) li.dataset.tone = 'refused';
  const text = make('div', 'activity-text'), line = make('p', 'activity-sentence');
  for (const part of sentence(e, oneServer)) {
    if (typeof part === 'string') line.append(part);
    else if (part.b !== undefined) line.append(make('strong', '', part.b));
    else if (part.code !== undefined) line.append(codeWithMarks(part.code, part.lines));
  }
  const meta = make('p', 'activity-meta', [activityClock.format(when), e.source ? `from ${e.source}` : ''].filter(Boolean).join(' · '));
  text.append(line, meta);
  li.append(activityIcon(group), text);
  items.push(li);
  return items;
}
function activityFields(before = '') {
  const day = $('activity-day').value;
  let from = '', to = '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    const start = new Date(`${day}T00:00:00`);
    from = String(Math.floor(start.getTime() / 1000)); to = String(Math.floor(start.getTime() / 1000) + 86399);
  }
  return { before, person: $('activity-person').value, server: $('activity-server').value, what: activityWhat, from, to };
}
// What Activity shows (ADR 0019): a tab for each kind of work. Three hold
// several of the record's groups, and offer each as a second row; the
// server reads the tab's own name for all of them.
const activityTabs = [
  { id: '', label: 'Everything', icon: ['M4 6.5h4M4 12h4M4 17.5h4', 'M11 6.5h9M11 12h9M11 17.5h6'] },
  { id: 'signing', label: 'Sign-ins', all: 'All sign-ins', icon: activityIcons.sign, subs: [['sign-ins', 'Signing in and out'], ['accounts', 'Passwords, codes and passkeys']] },
  { id: 'connections', label: 'Connections', all: 'All connections', icon: activityIcons.session, subs: [['sessions', 'Sessions'], ['commands', 'Command lines'], ['files', 'Files']] },
  { id: 'requests', label: 'Requests', icon: activityIcons.requests },
  { id: 'people', label: 'People', icon: activityIcons.people },
  { id: 'servers', label: 'Servers', icon: activityIcons.server },
  { id: 'keybash', label: 'Keybash', all: 'All of Keybash', icon: ['M12 3.2l8 4.3v9L12 20.8l-8-4.3v-9z', 'M4 7.5l8 4.3 8-4.3M12 11.8v9'], subs: [['console', 'Console and the record'], ['certificate', 'Certificate'], ['updates', 'Updates'], ['backups', 'Backups'], ['alerts', 'Alerts']] },
];
// What is chosen: a tab's name, or one group of a tab's second row.
let activityWhat = '';
const tabOfWhat = what => activityTabs.find(tab => tab.id === what || tab.subs?.some(([id]) => id === what)) ?? activityTabs[0];
function tabIcon(paths) {
  const svg = document.createElementNS(svgNS, 'svg');
  for (const [key, value] of [['viewBox', '0 0 24 24'], ['aria-hidden', 'true'], ['focusable', 'false'], ['class', 'activity-tab-glyph']]) svg.setAttribute(key, value);
  for (const d of paths) { const path = document.createElementNS(svgNS, 'path'); path.setAttribute('d', d); svg.append(path); }
  return svg;
}
// The line under the chosen tab, and the chosen tab in view. A row wider than
// the page scrolls sideways, with the chosen tab in the middle, so a
// neighbour cut by each edge shows there is more.
function placeTabInk(centre = false) {
  const bar = $('activity-tabs'), on = bar?.querySelector('[aria-selected="true"]'), ink = $('activity-tabs-ink');
  if (!on || !ink || !bar.offsetWidth) return;
  ink.style.width = `${on.offsetWidth}px`; ink.style.transform = `translateX(${on.offsetLeft}px)`;
  if (centre && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = on.offsetLeft - (bar.clientWidth - on.offsetWidth) / 2;
}
function paintActivityTabs(centre = false) {
  const bar = $('activity-tabs'), subs = $('activity-subtabs'), tab = tabOfWhat(activityWhat);
  if (!bar) return;
  if (!bar.querySelector('.activity-tab')) {
    for (const each of activityTabs) {
      const button = make('button', 'activity-tab'); button.type = 'button'; button.dataset.what = each.id;
      button.setAttribute('role', 'tab'); button.setAttribute('aria-controls', 'activity-list');
      button.append(tabIcon(each.icon), make('span', 'activity-tab-label', each.label));
      button.addEventListener('click', () => { void chooseActivity(each.id, bar); });
      bar.insertBefore(button, $('activity-tabs-ink'));
    }
  }
  for (const button of bar.querySelectorAll('.activity-tab')) {
    const chosen = button.dataset.what === tab.id;
    button.setAttribute('aria-selected', String(chosen)); button.tabIndex = chosen ? 0 : -1;
  }
  subs.hidden = !tab.subs; subs.replaceChildren();
  if (tab.subs) {
    subs.setAttribute('aria-label', `${tab.label}: which`);
    for (const [id, words] of [[tab.id, tab.all], ...tab.subs]) {
      const chip = make('button', 'activity-subtab', words); chip.type = 'button'; chip.setAttribute('aria-pressed', String(id === activityWhat));
      chip.addEventListener('click', () => { void chooseActivity(id, subs); });
      subs.append(chip);
    }
  }
  placeTabInk(centre);
}
async function chooseActivity(what, row) {
  if (what === activityWhat || busy) return;
  const focused = row.contains(document.activeElement);
  activityWhat = what;
  paintActivityTabs(true);
  await run(() => loadActivity());
  // While it works, run turns the buttons off, which takes the focus from the
  // one pressed: it goes back to the one now chosen in that row.
  if (focused) row.querySelector('[aria-selected="true"], [aria-pressed="true"]')?.focus();
}
// Arrow keys move along the tabs, as in any tab row; Home and End go to the ends.
$('activity-tabs')?.addEventListener('keydown', event => {
  const tabs = [...$('activity-tabs').querySelectorAll('.activity-tab')], at = tabs.indexOf(document.activeElement);
  if (at < 0) return;
  const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
  if (to === undefined) return;
  event.preventDefault();
  const next = tabs[(to + tabs.length) % tabs.length];
  next.focus(); next.click();
});
// A wheel turned over a row that scrolls sideways moves it sideways.
for (const id of ['activity-tabs', 'activity-subtabs']) {
  $(id)?.addEventListener('wheel', event => {
    const row = $(id);
    if (row.scrollWidth <= row.clientWidth || Math.abs(event.deltaY) <= Math.abs(event.deltaX)) return;
    event.preventDefault(); row.scrollLeft += event.deltaY;
  }, { passive: false });
}
if (typeof ResizeObserver === 'function' && $('activity-tabs')) new ResizeObserver(() => placeTabInk(true)).observe($('activity-tabs'));
function fillChoice(select, list, everyone) {
  const chosen = select.value;
  select.replaceChildren(make('option', '', everyone));
  select.firstChild.value = '';
  for (const item of list) { const option = make('option', '', item.name); option.value = item.id; select.append(option); }
  select.value = list.some(item => item.id === chosen) ? chosen : '';
}
async function loadActivity(older = false) {
  const data = await request('/api/activity', 'POST', activityFields(older ? activityState.more : ''));
  if (!activityPageOK(data)) throw new Error('invalid activity');
  if (!older) {
    activityState.lastDay = '';
    $('activity-list').replaceChildren();
    fillChoice($('activity-person'), data.people, 'Everyone');
    fillChoice($('activity-server'), data.servers, 'Every server');
  }
  // One server chosen: each line leaves its name out, and this says which.
  const chosen = $('activity-server'), oneServer = Boolean(chosen.value);
  $('activity-scope').hidden = !oneServer;
  if (oneServer) $('activity-scope').replaceChildren('Only ', make('strong', '', chosen.selectedOptions[0]?.textContent ?? ''), ': its name is left out of each line.');
  $('activity-list').append(...data.entries.flatMap(e => activityRow(e, oneServer)));
  activityState.more = data.more;
  $('activity-older').hidden = !data.more;
  $('activity-empty').hidden = $('activity-list').children.length > 0;
  $('activity-empty').textContent = Object.values(activityFields()).some(Boolean) ? 'Nothing matches these choices.' : 'Nothing here yet.';
  $('activity-clear').hidden = !Object.values(activityFields()).some(Boolean);
  // A chain that does not hold is said plainly, where it stops following.
  $('activity-broken').hidden = !data.broken;
  $('activity-broken').textContent = data.broken ? `This record was changed outside Keybash${data.at ? `: entries from number ${data.at} on do not follow the ones before them` : ''}. Keybash goes on recording; whoever administers this server should find out what happened.` : '';
}
for (const id of ['activity-person', 'activity-server', 'activity-day']) $(id)?.addEventListener('change', () => { void run(() => loadActivity()); });
$('activity-filters')?.addEventListener('submit', event => event.preventDefault());
$('activity-clear')?.addEventListener('click', () => {
  for (const id of ['activity-person', 'activity-server', 'activity-day']) $(id).value = '';
  activityWhat = ''; paintActivityTabs(true);
  void run(() => loadActivity());
});
$('activity-older')?.addEventListener('click', () => { void run(() => loadActivity(true)); });

// ── Sessions: who is connected now (ADR 0014) ──────────────────────────────
// The list is asked for again every five seconds while it is shown and the
// tab is visible, and not while a sheet is open over it. Asking is not use,
// so a page left open keeps nobody signed in.
const liveWhat = { terminal: 'Terminal', desktop: 'Desktop', files: 'Files' };
const liveNameOK = n => typeof n === 'object' && n !== null && idOK(n.id) && typeof n.name === 'string' && n.name.length <= 160;
const liveOK = rows => Array.isArray(rows) && rows.length <= 4096 && rows.every(r => typeof r === 'object' && r !== null && idOK(r.id) &&
  liveNameOK(r.person) && liveNameOK(r.server) && liveNameOK(r.account) && Object.hasOwn(liveWhat, r.what) &&
  (r.files === undefined || r.what === 'files' && ['download', 'both'].includes(r.files)) && textOK(r.from, 64) && Number.isSafeInteger(r.started) && r.started > 0);
let liveTimer = 0;
function since(started) {
  const when = new Date(started * 1000), now = new Date();
  const clock = when.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  const day = when.toDateString() === now.toDateString() ? '' : `${dateText(when)}, `;
  return `since ${day}${clock} (${duration(Math.max(0, Math.floor((now - when) / 1000)))})`;
}
function liveRow(row) {
  const item = make('article', 'record live-session'); item.dataset.session = row.id;
  const person = row.person.name || 'Someone', server = row.server.name || 'a server';
  const tile = make('span', 'record-icon', person[0]); tile.setAttribute('aria-hidden', 'true');
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  // Auditors have no People page to open.
  if (role === 'admin') name.append(pageLink(`/users/${row.person.id}`, person, 'record-link')); else name.textContent = person;
  const what = row.what === 'files' ? `Files (${row.files === 'download' ? 'download only' : 'upload and download'})` : liveWhat[row.what];
  const where = make('p', 'record-meta');
  where.append(`${what} on `, pageLink(`/servers/${row.server.id}`, server, 'record-link'), row.account.name ? ` as ${row.account.name}` : '');
  titles.append(name, where, make('p', 'record-meta', `${row.from ? `From ${row.from}, ` : ''}${since(row.started)}`));
  const actions = make('div', 'record-actions');
  if (role === 'admin') {
    const record = { id: row.id, name: `${person}: ${what.toLowerCase()} on ${server}` };
    buttonIn(actions, 'End', 'ghost destructive', () => askConfirm('endsession', record));
    // Ends it, and keeps them out of this account until unblocked (ADR 0016).
    buttonIn(actions, 'End and block', 'ghost destructive', () => askConfirm('endblock', record));
  }
  item.append(tile, titles, make('span', 'pill live-pill', 'Open'), actions);
  return item;
}
async function loadSessions() {
  clearTimeout(liveTimer);
  const rows = await request('/api/sessions');
  if (!liveOK(rows)) throw new Error('invalid sessions');
  if (route.name !== 'sessions') return;
  $('sessions').replaceChildren(...rows.map(liveRow));
  $('sessions-empty').hidden = rows.length > 0;
  const count = rows.length === 1 ? 'One session is open now.' : `${rows.length} sessions are open now.`;
  if ($('sessions-count').textContent !== count) $('sessions-count').textContent = count;
  $('sessions-count').hidden = rows.length === 0;
  liveTimer = setTimeout(pollSessions, 5000);
}
// A poll changes only the list and says nothing when it fails; it stops once
// the sign-in has ended.
function pollSessions() {
  clearTimeout(liveTimer);
  if (route.name !== 'sessions' || document.visibilityState !== 'visible' || document.body.dataset.stage !== 'ready') return;
  if (busy || document.querySelector('dialog[open]')) { liveTimer = setTimeout(pollSessions, 5000); return; }
  void loadSessions().catch(error => { if (![401, 403].includes(error?.status)) liveTimer = setTimeout(pollSessions, 5000); });
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') pollSessions(); });

// ── Requests: access on request (ADR 0019) ─────────────────────────────────
// Approvers and administrators answer here; auditors read. Only what is open
// comes: requests waiting for an answer, and the access approved ones give
// now. Activity keeps the rest. The list is asked for again every 30 seconds
// while it is shown, as Your servers is.
const requestOK = q => typeof q === 'object' && q !== null && idOK(q.id) && idOK(q.account) && typeof q.username === 'string' && q.username.length <= 128 &&
  Array.isArray(q.servers) && q.servers.length <= 3 && q.servers.every(w => typeof w === 'object' && w !== null && typeof w.name === 'string' && w.name.length >= 1 && w.name.length <= 160 && ['ssh', 'rdp'].includes(w.protocol)) &&
  Number.isInteger(q.reaches) && q.reaches >= q.servers.length && q.reaches <= 256 && idOK(q.person) && textOK(q.person_name, 64) && requestTimes.includes(q.seconds) && reasonOK(q.reason) &&
  Number.isSafeInteger(q.asked) && q.asked > 0 && ['waiting', 'approved'].includes(q.state) && [q.expires, q.answered, q.until].every(n => n === undefined || Number.isSafeInteger(n) && n > 0) &&
  textOK(q.by_name, 64) && ['answer', 'end', 'own', 'running'].every(key => q[key] === undefined || q[key] === true) &&
  (q.state === 'waiting' ? q.expires !== undefined && q.running === undefined : q.running === true && q.answered !== undefined && q.until > q.answered) && (q.end === undefined || q.running === true) &&
  (q.to === undefined || Array.isArray(q.to) && q.to.length >= 1 && q.to.length <= 16 && q.to.every(name => typeof name === 'string' && name.length >= 1 && name.length <= 64) && q.state === 'waiting') &&
  (q.any_approver === undefined || q.any_approver === true && q.to === undefined && q.state === 'waiting');
const requestsOK = d => typeof d === 'object' && d !== null && Array.isArray(d.requests) && d.requests.length <= 60 && d.requests.every(requestOK) &&
  new Set(d.requests.map(q => q.id)).size === d.requests.length && Number.isSafeInteger(d.more) && d.more >= 0 && Number.isSafeInteger(d.waiting) && d.waiting >= 0;
let requestsTimer = 0;
// The count beside Requests in the rail: the requests the viewer may answer now.
function paintRequestCount(count) {
  const badge = $('rail-requests');
  if (!badge) return;
  badge.hidden = !count; badge.textContent = String(count);
  badge.setAttribute('aria-label', `${count} ${count === 1 ? 'request waits' : 'requests wait'} for your answer`);
}
async function checkRequests() {
  try { const data = await request('/api/requests'); if (requestsOK(data)) paintRequestCount(data.waiting); } catch { /* the Requests page itself reports this */ }
}
const serverNames = q => q.reaches > q.servers.length ? `${q.servers.map(w => w.name).join(', ')} and ${q.reaches - q.servers.length} more` : nameList(q.servers.map(w => w.name));
// Who may answer a waiting request: the approvers the server names (you,
// when one is the viewer), or any approver, and always an administrator.
function answerersWords(q) {
  const named = (q.to ?? []).map(name => name === myName ? 'you' : name).sort((a, b) => (b === 'you') - (a === 'you') || a.localeCompare(b));
  return named.length ? `${nameList(named)}, or an administrator` : q.any_approver ? 'any approver, or an administrator' : 'an administrator; no approver can answer it';
}
// Who it goes to, and when it expires, in one line. Its section says it
// waits, so the row carries no state of its own.
const requestAfter = q => `${q.own ? 'Yours: it goes' : 'Goes'} to ${answerersWords(q)}. It expires ${momentWords(q.expires)} if nobody answers.`;
function requestRow(q) {
  const item = make('article', 'record request-row'); item.dataset.request = q.id;
  const who = q.person_name || 'Someone since deleted';
  const tile = make('span', 'record-icon', who[0]); tile.setAttribute('aria-hidden', 'true');
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  // Approvers have no People or Accounts page to open.
  name.append(role === 'admin' && q.person_name ? pageLink(`/users/${q.person}`, who, 'record-link') : who, q.own ? ' (you)' : '', ' asks for ');
  name.append(!q.username ? 'an account since removed' : role === 'approver' ? make('strong', 'request-account', q.username) : pageLink(`/accounts/${q.account}`, q.username, 'record-link'));
  titles.append(name);
  const meta = [`For ${timeWords[q.seconds]}`, `asked ${momentWords(q.asked)}`];
  if (q.servers.length) meta.unshift(`On ${serverNames(q)}`);
  titles.append(make('p', 'record-meta', meta.join(' · ')));
  const reason = make('p', 'request-reason'); reason.append(make('q', '', q.reason)); titles.append(reason);
  titles.append(make('p', 'server-access request-after', requestAfter(q)));
  const actions = make('div', 'record-actions');
  if (q.answer) { buttonIn(actions, 'Approve', '', () => openAnswer(q, true)); buttonIn(actions, 'Deny', 'ghost destructive', () => openAnswer(q, false)); }
  if (q.own) buttonIn(actions, 'Withdraw', 'secondary', () => { void run(() => withdrawOwn(q)); });
  item.append(tile, titles, actions);
  return item;
}
async function loadRequests() {
  clearTimeout(requestsTimer);
  const data = await request('/api/requests');
  if (!requestsOK(data)) throw new Error('invalid requests');
  paintRequestCount(data.waiting);
  // Administrators and auditors see the rules too, read from the accounts.
  const reads = role === 'admin' || role === 'auditor';
  if (reads && route.name === 'requests') await loadServerList();
  if (route.name !== 'requests') return;
  const waiting = data.requests.filter(q => q.state === 'waiting'), running = data.requests.filter(q => q.running);
  const rules = reads ? accountList.filter(a => a.needs_approval.length).sort((a, b) => a.username.localeCompare(b.username) || a.id.localeCompare(b.id)) : [];
  const nothing = !data.requests.length && !rules.length;
  $('requests-waiting').replaceChildren(...waiting.map(requestRow)); $('requests-running').replaceChildren(...running.map(runningRow));
  $('requests-rules').replaceChildren(...rules.map(account => ruleRow(account)));
  // With rules but nothing open, Waiting still says so, in its place.
  if (!waiting.length && !nothing) $('requests-waiting').append(make('p', 'hint requests-none', role === 'approver' ? 'Nothing waits for your answer now.' : 'Nothing waits for an answer now.'));
  if (role === 'admin' && !rules.length && !nothing) $('requests-rules').append(make('p', 'hint rule-none', 'Nobody needs approval for any account now.'));
  $('requests-waiting-head').hidden = nothing; $('requests-running-head').hidden = !running.length;
  $('requests-rules-head').hidden = nothing || !rules.length && role !== 'admin';
  $('new-rule').hidden = role !== 'admin' || !accountList.length;
  $('requests-waiting-count').textContent = String(waiting.length); $('requests-waiting-count').hidden = !waiting.length;
  $('requests-empty').replaceChildren();
  if (nothing) {
    let start;
    if (role === 'admin' && accountList.length) { start = make('button', '', 'New rule'); start.type = 'button'; start.addEventListener('click', () => openRule()); }
    $('requests-empty').append(emptyState(role === 'approver' ? 'Nothing waits for you' : 'No rules yet', role === 'approver' ? 'When someone asks for an account you approve for, their request waits here for your answer.' :
      role === 'auditor' ? 'When an administrator makes people on an account need approval, the rule shows here, and each request while it waits or runs.' : accountList.length ?
      'Make a rule: who on an account needs approval, for how long each time, and who approves. They ask on Your servers, and their requests wait here.' :
      'Make an account first, on Accounts, and put people on it. Then a rule says who on it needs approval.', 'ask', start));
  }
  $('requests-more').hidden = !data.more;
  $('requests-more').textContent = `${data.more} more ${data.more === 1 ? 'request is' : 'requests are'} not shown here.`;
  // Where answered requests went: Activity, for those who read it.
  $('requests-history').hidden = nothing && role !== 'approver';
  $('requests-history-open').hidden = !reads;
  $('requests-history-text').replaceChildren(make('strong', '', reads ? 'Answered and ended requests leave this page.' : 'Answered requests leave this page.'),
    reads ? ' Activity keeps each one for good: who asked, who answered, and why.' : ' What you approve shows above while it runs; administrators and auditors keep the whole record in Activity.');
  requestsTimer = setTimeout(pollRequests, 30000);
}
// The way to answered requests opens Activity on its Requests tab.
$('requests-history-open')?.addEventListener('click', () => { activityWhat = 'requests'; });
// Access a request gave, while it runs: who, where, and how much of its time
// is left, on a bar that empties. Its approver may end it.
function leftLong(until) {
  const left = until - Math.floor(Date.now() / 1000);
  if (left < 60) return 'Under a minute left';
  const minutes = Math.ceil(left / 60), hours = Math.floor(minutes / 60), days = Math.floor(hours / 24);
  if (hours < 1) return `${minutes} min left`;
  if (days < 1) return `${hours} h${minutes % 60 ? ` ${minutes % 60} min` : ''} left`;
  return `${days} ${days === 1 ? 'day' : 'days'}${hours % 24 ? ` ${hours % 24} h` : ''} left`;
}
function runningRow(q) {
  const item = make('article', 'record running-row'); item.dataset.request = q.id;
  const who = q.person_name || 'Someone since deleted', now = Math.floor(Date.now() / 1000);
  const tile = make('span', 'record-icon', who[0]); tile.setAttribute('aria-hidden', 'true');
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name');
  name.append(role === 'admin' && q.person_name ? pageLink(`/users/${q.person}`, who, 'record-link') : who, q.own ? ' (you)' : '', ' on ');
  name.append(!q.username ? 'an account since removed' : role === 'approver' ? make('strong', 'request-account', q.username) : pageLink(`/accounts/${q.account}`, q.username, 'record-link'));
  const meta = [`Approved by ${q.by_name || 'someone since deleted'}`, `for ${timeWords[q.seconds]}`];
  if (q.servers.length) meta.unshift(`On ${serverNames(q)}`);
  const time = make('div', 'running-time'), bar = make('progress', 'running-bar'), left = make('p', 'running-left');
  bar.max = q.until - q.answered; bar.value = Math.max(0, q.until - now); bar.setAttribute('aria-label', 'Time left');
  left.append(make('strong', '', leftLong(q.until)), ` · ends ${momentWords(q.until)}`);
  time.append(bar, left); titles.append(name, make('p', 'record-meta', meta.join(' · ')), time);
  if (q.until - now < soon) item.dataset.soon = '';
  item.append(tile, titles);
  if (q.end) { const actions = make('div', 'record-actions'); buttonIn(actions, 'End now', 'ghost destructive', () => askConfirm('endrequest', { id: q.id, name: `${who} on ${q.username || 'the account'}` })); item.append(actions); }
  return item;
}
// A poll changes only the list and says nothing when it fails; it stops once
// the sign-in has ended.
function pollRequests() {
  clearTimeout(requestsTimer);
  if (route.name !== 'requests' || document.visibilityState !== 'visible' || document.body.dataset.stage !== 'ready') return;
  if (busy || document.querySelector('dialog[open]')) { requestsTimer = setTimeout(pollRequests, 30000); return; }
  void loadRequests().catch(error => { if (![401, 403].includes(error?.status)) requestsTimer = setTimeout(pollRequests, 30000); });
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') pollRequests(); });
async function withdrawOwn(q) {
  try { await request(`/api/requests/${q.id}/withdraw`, 'POST', {}); notice(`Withdrawn: your request for ${q.username}.`); }
  catch (error) { if (![404, 409].includes(error?.status)) throw error; notice('That request was answered or ended meanwhile.'); }
  await loadRequests();
}
// Approving or denying, on a sheet that says what it gives. Each needs a
// factor proved in the last ten minutes, asked for when it is not.
let answerAt = null;
function openAnswer(q, approve) {
  if (busy) return;
  const who = q.person_name || 'someone since deleted', where = q.servers.length ? ` on ${serverNames(q)}` : '';
  answerAt = { id: q.id, approve, who, username: q.username, seconds: q.seconds }; dialogNotice(''); $('answer-form').reset();
  $('answer-title').textContent = approve ? `Approve ${who}’s request?` : `Deny ${who}’s request?`;
  $('answer-lead').textContent = approve ? `${who} can connect as ${q.username}${where} for ${timeWords[q.seconds]}, from now. Then their sessions through it end. They stay on it, and can ask again.` :
    `${who} does not get ${q.username}. Their card shows your reason, if you give one, and they can ask again.`;
  $('answer-reason').replaceChildren(make('q', '', q.reason));
  $('answer-note-field').hidden = approve;
  $('answer-submit').textContent = approve ? 'Approve' : 'Deny'; $('answer-submit').className = approve ? '' : 'danger';
  $('answer-dialog').showModal();
  if (!approve) $('answer-note').focus();
}
$('answer-cancel')?.addEventListener('click', () => $('answer-dialog').close());
$('answer-dialog')?.addEventListener('close', () => { answerAt = null; });
bind('answer-form', async () => {
  const at = answerAt, note = at?.approve ? '' : oneLine($('answer-note').value);
  if (!at) return;
  if (note && !reasonOK(note)) { notice('A reason is 3 to 200 characters on one line, or none.'); return; }
  try { await request(`/api/requests/${at.id}/${at.approve ? 'approve' : 'deny'}`, 'POST', at.approve ? {} : { reason: note }); }
  catch (error) {
    if (at.approve && error?.status === 422) throw Object.assign(new Error('clock'), { status: 'answer-clock' });
    if (![404, 409].includes(error?.status)) throw error;
    $('answer-dialog').close(); await loadRequests();
    throw Object.assign(new Error('stale'), { status: 'answer-stale' });
  }
  $('answer-dialog').close(); await loadRequests();
  notice(at.approve ? `Approved: ${at.who} can connect as ${at.username} until ${momentWords(Math.floor(Date.now() / 1000) + at.seconds)}.` : `Denied: ${at.who}’s request for ${at.username}.`);
});

async function loadInstallation() {
  const data = await request('/api/installation');
  // A release's name, or a dry run's (ADR 0013); empty for a build from source.
  if (typeof data?.version !== 'string' || !/^(?:v\d{1,4}\.\d{1,4}\.\d{1,4}(?:-rc\d{1,4})?)?$/.test(data.version) || data.version && !data.revision ||
    typeof data?.revision !== 'string' || !/^(?:[0-9a-f]{40})?$/.test(data.revision) || typeof data.built !== 'string' || data.built !== '' && Number.isNaN(Date.parse(data.built)) ||
    typeof data.modified !== 'boolean' || typeof data.ssh !== 'boolean' || typeof data.rdp !== 'boolean' || !Number.isInteger(data.servers) || data.servers < 0 || data.servers > 256 ||
    !['ask', 'personal', 'team'].includes(data.mode) || !Number.isInteger(data.others) || data.others < 0 || data.others > 256) throw new Error('invalid installation');
  showMode(data.mode, data.others);
  if (data.revision) {
    const link = document.createElement('a'); link.href = `https://github.com/denyfirst/keybash/commit/${data.revision}`; link.target = '_blank'; link.rel = 'noopener noreferrer';
    link.append(make('code', '', data.revision.slice(0, 7)));
    const notes = [];
    if (data.built) notes.push(`${data.version ? '' : 'built '}${dayOf(Date.parse(data.built) / 1000)}`);
    if (data.modified) notes.push('with local changes');
    // A release says its name first; a dry run says it is not a release.
    const lead = !data.version ? ['Built from source, commit '] : /-rc/.test(data.version) ? [make('strong', '', data.version), ', a dry run, not a release · commit '] : [make('strong', '', data.version), ' · commit '];
    $('install-version').replaceChildren(...lead, link, notes.length ? ` · ${notes.join(' · ')}` : '');
  } else $('install-version').textContent = 'Built from source; no commit recorded.';
  const kinds = data.ssh && data.rdp ? 'SSH and RDP' : data.ssh ? 'SSH' : data.rdp ? 'RDP' : '';
  $('install-serves').textContent = kinds ? `${kinds}, to ${data.servers} ${data.servers === 1 ? 'server' : 'servers'} on the Servers page.` : 'No servers: this copy connects to none.';
  // An installation with RDP is rebuilt with its runtime.
  if (data.rdp && !$('command-build').textContent.endsWith(' --with-rdp')) $('command-build').textContent += ' --with-rdp';
  installRDP = data.rdp; runningVersion = data.version;
  // A release updates from a release; a build from source, from its checkout.
  if (!updateWayChosen) showUpdateWay(runningVersion && !/-rc/.test(runningVersion) ? 'release' : 'source');
  await Promise.all([loadCertificate(), loadReleases()]);
}

// ── Keybash's own certificate (ADR 0037) ────────────────────────────────
// What browsers check before they open Keybash. The server takes a new one
// from its files while it runs, and from this page; the card says until when
// the one in use is valid, and why new files were not taken.
const certificateStates = ['current', 'soon', 'ended', 'not-yet'], certificateNotices = ['soon', 'ended', 'not-yet', 'refused'];
const certificateWhy = {
  missing: 'a file is missing', closed: 'Keybash’s own account may not read a file', garbled: 'the files do not hold a certificate and a private key as PEM text',
  locked: 'the private key is locked with a passphrase', mismatch: 'the private key belongs to another certificate', key: 'browsers do not take its kind of key',
  purpose: 'it is not a certificate for a website', 'other-name': 'it does not name the address people open Keybash at', 'not-yet': 'it is not valid yet', ended: 'it has ended',
};
// The same words for what was given on this page.
const certificateGiven = { ...certificateWhy, garbled: 'it does not read as a certificate and a private key' };
const certificateSorted = {
  large: 'That is more than a certificate and its key. Choose only the files your authority gave you.',
  kind: 'That is not PEM text: a .pfx, a .p7b, or a key in another form. The steps on the card say how to turn it into PEM.',
  nothing: 'No certificate was found there. It begins with -----BEGIN CERTIFICATE-----.',
  keys: 'Two different private keys are there. Give only the one that belongs to the certificate.',
};
const certificateKinds = { rsa: 'RSA, 3072 bits', ecdsa: 'ECDSA, P-256' };
let certificateView = null, certificateTimer = 0;
const secondsOK = value => Number.isSafeInteger(value) && Math.abs(value) < 1e12;
const certificateRequestOK = r => r === null || typeof r === 'object' && Object.hasOwn(certificateKinds, r.kind) && secondsOK(r.made) &&
  typeof r.text === 'string' && r.text.length <= 8192 && /^-----BEGIN CERTIFICATE REQUEST-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE REQUEST-----\n$/.test(r.text);
const certificateOK = d => typeof d === 'object' && d !== null && (d.available === false || d.available === true && typeof d.host === 'string' && d.host.length >= 1 && d.host.length <= 253 &&
  typeof d.issuer === 'string' && d.issuer.length <= 260 && typeof d.self === 'boolean' && typeof d.alone === 'boolean' && [d.from, d.until, d.now].every(secondsOK) && d.from < d.until &&
  /^SHA256:[0-9a-f]{64}$/.test(d.print) && certificateStates.includes(d.state) && (d.refused === '' || Object.hasOwn(certificateWhy, d.refused)) && (d.notice === '' || certificateNotices.includes(d.notice)) &&
  typeof d.page === 'boolean' && secondsOK(d.trying) && certificateRequestOK(d.request));
function certificateWords(d) {
  if (d.trying) return ['checking', 'Being tried', ['A new one, for a minute: it stays once the browser of the administrator who gave it has taken it. If not, the one from before comes back.']];
  const until = dayOf(d.until), days = Math.ceil((d.until - d.now) / 86400), left = days <= 1 ? 'within a day' : `in ${days} days`;
  switch (d.state) {
    case 'soon': return ['warn', days <= 1 ? 'Ends within a day' : `Ends in ${days} days`, [`It ends on ${until}, ${left}. Replace it before then: after that, browsers do not open Keybash.`]];
    case 'ended': return ['danger', 'Ended', [`It ended on ${until}. Browsers warn, or do not open Keybash at all, until a new one is in its place.`]];
    case 'not-yet': return ['danger', 'Not valid yet', [`It is valid from ${dayOf(d.from)}, by this server’s clock. Check that clock, or the certificate.`]];
    default: return ['current', 'Valid', ['Browsers check it before they open ', { b: d.host }, `. It ends on ${until}, ${left}.`]];
  }
}
async function loadCertificate() {
  const data = await request('/api/certificate');
  if (!certificateOK(data)) throw new Error('invalid certificate');
  // The menu's mark goes by what the card says, as soon as it says it.
  showCertificate(data.notice ? { state: data.notice, until: data.until } : undefined);
  $('install-certificate').hidden = !data.available;
  certificateView = data; clearTimeout(certificateTimer);
  if (!data.available) return;
  if (data.trying && route.name === 'installation') certificateTimer = setTimeout(() => { if (route.name === 'installation' && !busy) loadCertificate().catch(() => {}); }, 1000 * Math.max(2, Math.min(62, data.trying - data.now + 2)));
  const [state, pill, words] = certificateWords(data);
  $('certificate-pill').dataset.state = state; $('certificate-pill').textContent = pill;
  $('certificate-state').replaceChildren(...words.map(part => typeof part === 'string' ? part : make('strong', '', part.b)));
  $('certificate-life').dataset.state = data.state;
  $('certificate-life').style.setProperty('--life', `${(100 * Math.min(1, Math.max(0, (data.now - data.from) / (data.until - data.from)))).toFixed(1)}%`);
  $('certificate-from').textContent = dayOf(data.from); $('certificate-until').textContent = dayOf(data.until);
  $('certificate-refused').hidden = !data.refused;
  $('certificate-refused').textContent = data.refused ? `The new files on the server were not taken: ${certificateWhy[data.refused]}. Keybash goes on with the certificate it has${data.page ? '' : ' until it restarts'}.` : '';
  $('certificate-issuer').textContent = data.self ? 'Itself: each device has to be told to trust it.' : data.issuer || 'An authority it does not name';
  $('certificate-alone').hidden = !data.alone;
  $('certificate-print').textContent = data.print;
  $('certificate-source').textContent = data.page ? 'This page: an administrator put it in place.' : 'The files on its server, in /etc/keybash/tls.';
  const waits = data.request;
  $('certificate-request').hidden = !waits;
  $('certificate-request-pem').textContent = waits?.text ?? '';
  $('certificate-request-text').textContent = waits ? `Made on ${dayOf(waits.made)} for ${data.host}, ${certificateKinds[waits.kind]}. Send it to your certificate authority, then put the certificate it answers with in place here.` : '';
  $('certificate-replace').textContent = waits ? 'Put the answer in place' : 'Replace';
  $('certificate-replace').setAttribute('aria-disabled', String(data.trying > 0));
}
const certificateWay = () => document.querySelector('input[name=certificate-way]:checked')?.value ?? 'ask';
function showCertificateWay() {
  const way = certificateWay();
  $('certificate-dialog').dataset.way = way;
  $('certificate-submit').textContent = way === 'ask' ? 'Make the request' : 'Put it in place';
}
function clearCertificateForm() { for (const id of ['certificate-text', 'certificate-key', 'certificate-files']) $(id).value = ''; }
function openCertificate(way) {
  if (busy || !certificateView?.available || certificateView.trying) return;
  const waits = certificateView.request !== null, chosen = way ?? (waits ? 'answer' : 'ask');
  clearCertificateForm(); dialogNotice('');
  $('certificate-dialog').dataset.step = 'give'; $('certificate-title').textContent = 'Replace the certificate';
  $('certificate-host').textContent = certificateView.host; $('certificate-kind').value = 'rsa';
  $('certificate-way-ask').hidden = waits; $('certificate-way-answer').hidden = !waits;
  document.querySelectorAll('input[name=certificate-way]').forEach(el => { el.checked = el.value === chosen; });
  showCertificateWay();
  if (!$('certificate-dialog').open) $('certificate-dialog').showModal();
  document.querySelector('input[name=certificate-way]:checked').focus();
}
$('certificate-replace')?.addEventListener('click', () => { if ($('certificate-replace').getAttribute('aria-disabled') !== 'true') openCertificate(); });
document.querySelectorAll('input[name=certificate-way]').forEach(el => el.addEventListener('change', () => { dialogNotice(''); showCertificateWay(); }));
$('certificate-cancel')?.addEventListener('click', () => $('certificate-dialog').close());
$('certificate-done')?.addEventListener('click', () => $('certificate-dialog').close());
$('certificate-dialog')?.addEventListener('close', () => { clearCertificateForm(); });
// While a certificate is tried, the sheet that says how it goes stays.
$('certificate-dialog')?.addEventListener('cancel', event => { if ($('certificate-dialog').dataset.step === 'try') event.preventDefault(); });
$('certificate-forget')?.addEventListener('click', () => {
  if (!busy && certificateView?.request) askConfirm('certificaterequest', { name: `The request of ${dayOf(certificateView.request.made)}` });
});
$('certificate-download')?.addEventListener('click', () => {
  const text = certificateView?.request?.text; if (!text) return;
  const link = make('a'), url = URL.createObjectURL(new Blob([text], { type: 'application/pkcs10' }));
  link.href = url; link.download = 'keybash.csr'; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
});
$('certificate-choose')?.addEventListener('click', () => $('certificate-files').click());
$('certificate-files')?.addEventListener('change', async () => {
  const files = [...$('certificate-files').files];
  if (!files.length) return;
  let given;
  try { given = files.some(file => file.size > 60 * 1024) ? { why: 'large' } : sortGiven(await Promise.all(files.map(async file => new Uint8Array(await file.arrayBuffer())))); }
  catch { given = { why: 'nothing' }; }
  $('certificate-files').value = '';
  if (given.why) { notice(certificateSorted[given.why]); return; }
  if (given.certificates) $('certificate-text').value = given.certificates;
  // A request's answer needs no key: one in the same files stays on this device.
  if (given.key && certificateWay() === 'own') $('certificate-key').value = given.key;
  notice(`${files.length === 1 ? files[0].name : `${files.length} files`}: ${[given.certificates && 'certificate', given.key && certificateWay() === 'own' && 'private key'].filter(Boolean).join(' and ') || 'no certificate'} read.`);
});
bind('certificate-form', async () => {
  const way = certificateWay();
  if (way === 'ask') {
    try { await request('/api/certificate/request', 'POST', { key: $('certificate-kind').value }); }
    catch (error) { if (error.status !== 409) throw error; } // one waits already: the card shows it
    $('certificate-dialog').close(); await loadCertificate();
    $('certificate-request').scrollIntoView({ block: 'nearest' }); $('certificate-download').focus();
    return;
  }
  const given = sortGiven([$('certificate-text').value, way === 'own' ? $('certificate-key').value : '']);
  if (given.why) { notice(certificateSorted[given.why]); return; }
  if (!given.certificates) { notice(certificateSorted.nothing); return; }
  if (way === 'own' && !given.key) { notice('The private key is missing: choose its file, or paste it.'); return; }
  let answer;
  try { answer = await request('/api/certificate/replace', 'POST', { certificate: given.certificates, key: way === 'own' ? given.key : '' }); }
  catch (error) {
    if (error.status !== 409) throw error;
    await loadCertificate();
    notice(certificateView.trying ? 'Another certificate is being tried at this moment. Wait a minute, then try again.' : 'The request was deleted meanwhile. Make a new one.'); return;
  } finally { given.key = ''; }
  if (answer?.problem) {
    if (!Object.hasOwn(certificateGiven, answer.problem)) throw new Error('invalid answer');
    notice(way === 'answer' && answer.problem === 'mismatch' ? 'Not put in place: it was not made from this request. Ask your authority for the certificate of this one.' : `Not put in place: ${certificateGiven[answer.problem]}.`); return;
  }
  if (!Number.isInteger(answer?.seconds) || answer.seconds < 1 || answer.seconds > 600) throw new Error('invalid answer');
  clearCertificateForm(); await tryCertificate(answer.seconds);
});
// The minute in which this browser has to take it. Where it does, that is over
// before anyone reads it.
async function tryCertificate(seconds) {
  const dialog = $('certificate-dialog'), end = performance.now() + seconds * 1000;
  dialogNotice('');
  const show = (step, title, text) => { dialog.dataset.step = step; $('certificate-title').textContent = title; $('certificate-try-text').textContent = text; };
  show('try', 'Trying it in this browser', 'Keybash shows browsers the new certificate now, and this one opens a new connection with it.');
  const tick = () => {
    const left = Math.max(0, Math.ceil((end - performance.now()) / 1000));
    $('certificate-left-bar').max = seconds; $('certificate-left-bar').value = left;
    $('certificate-left').textContent = left ? `${left} s left, then the one from before is back` : 'The one from before is coming back…';
  };
  tick(); const ticking = setInterval(tick, 500);
  let how;
  try { how = await comeBack(() => request('/api/certificate/keep', 'POST', {}), seconds, { now: () => performance.now(), wait: ms => new Promise(done => { setTimeout(done, ms); }) }); }
  catch (error) { dialog.close(); throw error; }
  finally { clearInterval(ticking); }
  if (how === 'kept') {
    await loadCertificate();
    show('kept', 'The new certificate is in place', `This browser took it, and open sessions go on. It ends on ${dayOf(certificateView.until)}. ${certificateView.alone ? 'Only the certificate itself was given: if your authority sent more with it, such as a chain, put them in place together, or other devices may refuse Keybash.' : 'If your own organization signed it, open Keybash on another device too, to see that it knows the authority.'}`);
  } else if (how === 'undone') {
    await loadCertificate();
    show('undone', 'This browser did not take it', 'So the certificate from before is back, and nobody was locked out. Most often this device does not know the authority that signed the new one, or a certificate between the two was not given.');
  } else show('undone', 'Keybash does not answer', 'The certificate from before is back in place by now. Load this page again.');
  // The sheet was closed all the same: the words go under the page.
  if (!dialog.open) notice(`${$('certificate-title').textContent}. ${$('certificate-try-text').textContent}`);
}
$('certificate-again')?.addEventListener('click', () => openCertificate(certificateView?.request ? 'answer' : 'own'));
// Told to administrators on Your servers and by a mark on Installation.
function showCertificate(notice) {
  if (notice !== undefined && (typeof notice !== 'object' || notice === null || !certificateNotices.includes(notice.state) || !secondsOK(notice.until))) throw new Error('invalid session');
  knownCertificate = role === 'admin' && notice ? notice : null;
  if (!$('rail-certificate')) return;
  const until = knownCertificate ? dayOf(knownCertificate.until) : '';
  $('rail-certificate').hidden = !knownCertificate;
  $('certificate-notice-text').textContent = !knownCertificate ? '' : {
    soon: `Keybash’s own certificate ends on ${until}. Replace it before then, or browsers will not open Keybash.`,
    ended: `Keybash’s own certificate ended on ${until}. Browsers warn, or do not open Keybash, until it is replaced.`,
    'not-yet': 'Keybash’s own certificate is not valid yet, by this server’s clock.',
    refused: 'A new certificate for Keybash itself was not taken. It goes on with the one it has.',
  }[knownCertificate.state];
  $('certificate-notice').hidden = !knownCertificate || route.name !== 'access';
}

// Who uses it (ADR 0021): the pill, the words, and the move either way. The
// way back to just me waits until nobody else has an account here, and the
// server checks that again when the move is made.
function showMode(mode, others) {
  useMode = mode;
  const team = mode !== 'personal', waiting = team && others > 0;
  $('mode-pill').dataset.state = 'mode'; $('mode-pill').textContent = team ? 'A team' : 'Just me';
  $('mode-state').textContent = team ? 'Everyone signs in with their own account. People, Requests and Sessions are in the menu.' :
    'Only you sign in. People, Requests and Sessions are out of the menu, and every rule still applies.';
  $('mode-others').hidden = !waiting;
  $('mode-others-count').textContent = waiting ? `${others} ${others === 1 ? 'other person still has' : 'other people still have'} an account here.` : '';
  $('mode-move').textContent = team ? 'Back to just me' : 'Use with a team'; $('mode-move').setAttribute('aria-disabled', String(waiting));
  $('mode-hint').textContent = waiting ? '' : team ? 'Takes People, Requests and Sessions out of the menu. Nothing is removed. It asks for your authentication code.' :
    'Shows People, Requests and Sessions, and changes nothing else. When people join, decide on each account who connects directly and who needs approval. It asks for your authentication code.';
}
click('mode-move', async () => {
  if ($('mode-move').getAttribute('aria-disabled') === 'true') return;
  const to = useMode === 'personal' ? 'team' : 'personal';
  try { await request('/api/mode/change', 'POST', { mode: to }); } catch (error) {
    if (error.status !== 409) throw error;
    // Someone was added meanwhile, or another tab moved it first.
    await loadInstallation(); showPage(true);
    notice(to === 'personal' ? 'Someone else has an account here now, so the team pages stay.' : 'The team pages are shown already.'); return;
  }
  useMode = to; showPage(true); await loadInstallation();
  notice(to === 'personal' ? 'Just you again: People, Requests and Sessions are out of the menu.' : 'People, Requests and Sessions are in the menu now. Invite someone on People.');
});

// ── Signed releases (ADR 0013) ──────────────────────────────────────────
// The gateway asks the update checker, checks the list's signature itself,
// and says only a version a verified list names. The commands are written
// here around that version, which must be a release's name, and the signer
// line is the key this Keybash was built with, not one fetched beside the
// files it vouches for.
const releaseName = /^v\d{1,4}\.\d{1,4}\.\d{1,4}$/;
const signerLine = 'releases@denyfirst.dev namespaces="keybash-release@denyfirst.dev" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR denyfirst releases';
const releaseOutcomes = ['', 'found', 'none', 'unverified', 'no-name', 'unreachable', 'unreadable', 'unavailable'];
let installRDP = false, runningVersion = '', knownUpdate = '', knownCertificate = null, updateWayChosen = false, releaseTimer = 0;
function releasesOK(d) {
  return typeof d === 'object' && d !== null && typeof d.available === 'boolean' && typeof d.running === 'string' && /^(?:v\d{1,4}\.\d{1,4}\.\d{1,4}(?:-rc\d{1,4})?)?$/.test(d.running) &&typeof d.latest === 'string' && (d.latest === '' || releaseName.test(d.latest)) &&
    typeof d.newer === 'boolean' && (!d.newer || d.latest !== '') && releaseOutcomes.includes(d.outcome) && typeof d.checked === 'string' &&
    (d.checked === '' || !Number.isNaN(Date.parse(d.checked))) && typeof d.checking === 'boolean' && typeof d.daily === 'boolean' &&
    Number.isInteger(d.wait) && d.wait >= 0 && d.wait <= 60;
}
// The lines of docs/VERIFY.md for this release, with the RDP runtime where this
// installation has one. scripts/release-lines-test.sh runs those as they are
// written, and the browser test holds these equal to them.
function releaseCommands(v) {
  const folder = '"keybash_${V}_linux_amd64"', names = ['keybash', ...(installRDP ? ['keybash-rdp-runtime'] : [])];
  const archives = names.map(name => `"${name}_\${V}_linux_amd64.tar.gz"`);
  const get = `V=${v}
mkdir -p ~/keybash-releases/"\${V}" && cd ~/keybash-releases/"\${V}"
for f in SHA256SUMS SHA256SUMS.sig ${archives.join(' ')}; do
  for try in 1 2 3; do
    curl -fsSLO "https://github.com/denyfirst/keybash/releases/download/\${V}/\${f}" && break
    sleep 2
  done
done
echo '${signerLine}' > allowed_signers
{
  ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n keybash-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS &&
  awk -v v="\${V}" 'length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 { n[$2]++ } END { exit !(${names.map(name => `n["${name}_" v "_linux_amd64.tar.gz"] == 1`).join(' && ')}) }' SHA256SUMS &&
  sha256sum --ignore-missing -c SHA256SUMS &&
  rm -rf ${folder} &&
  ${archives.map(archive => `tar -xzf ${archive}`).join(' && ')}
} || {
  rm -rf ${folder} ${archives.join(' ')} SHA256SUMS SHA256SUMS.sig
  echo 'STOP: the release did not verify, and was removed'
}`;
  return [get, `V=${v}\ncd ~/keybash-releases/"\${V}" && sudo sh "keybash_\${V}_linux_amd64/scripts/upgrade.sh" --stage="\${PWD}/keybash_\${V}_linux_amd64"`];
}
function showUpdateWay(way) {
  for (const segment of $('update-way').querySelectorAll('.segment')) segment.setAttribute('aria-pressed', String(segment.dataset.way === way));
  $('update-release').hidden = way !== 'release'; $('update-source').hidden = way !== 'source';
}
$('update-way')?.addEventListener('click', event => {
  const segment = event.target.closest?.('.segment');
  if (segment) { updateWayChosen = true; showUpdateWay(segment.dataset.way); }
});
// What the last check found, in one line and a mark beside the title.
function releaseWords(d) {
  if (!d.available) return ['unknown', 'Not set up', ['This Keybash has no update checker. install.sh and upgrade.sh set it up: run an upgrade once.']];
  if (d.checking) return ['checking', 'Checking…', ['Asking GitHub for the latest release, and checking its signature.']];
  const latest = { b: d.latest };
  switch (d.outcome) {
    case '': return ['unknown', 'Not checked', ['Not checked since Keybash started. Check now, or turn on the daily check.']];
    case 'found':
      if (d.newer) return ['newer', `${d.latest} available`, [latest, ' is out, signed with the release key. This copy runs ', { b: d.running }, '. Update below.']];
      if (d.running === d.latest) return ['current', 'Up to date', ['This copy runs the latest release, ', latest, '.']];
      if (!d.running || /-rc/.test(d.running)) return ['unknown', `Latest: ${d.latest}`, ['The latest release is ', latest, `. This copy is ${d.running ? 'a dry run' : 'built from source'}, so Keybash cannot tell whether it is older.`]];
      return ['danger', 'Do not go back', ['This copy runs ', { b: d.running }, ', but the latest release GitHub names is ', latest, ', which is older. A newer one was taken down, or somebody changed what is latest. An older release brings back every fault mended since.']];
    case 'none': return ['unknown', 'No release yet', ['No release of Keybash is published yet. Update from your source checkout below.']];
    case 'unverified': return ['danger', 'Do not update', ['The release list GitHub served does not verify with the release key. Do not update until a check verifies again. This is in Activity.']];
    case 'no-name': return ['warn', 'Check failed', ['github.com could not be resolved from this server. The checker uses the local resolver at 127.0.0.53 (systemd-resolved) or a public DNS server; see the guide.']];
    case 'unreachable': return ['warn', 'Check failed', ['GitHub could not be reached from this server. Check its connection to the internet, and try again later.']];
    case 'unreadable': return ['warn', 'Check failed', ['The release list could not be read. Try again later.']];
    default: return ['warn', 'Check failed', ['The update checker did not answer. Try again; if it keeps failing, run an upgrade to set it up again.']];
  }
}
function showReleases(d) {
  const [state, pill, words] = releaseWords(d);
  $('release-pill').dataset.state = state; $('release-pill').textContent = pill;
  $('release-state').replaceChildren(...words.map(part => typeof part === 'string' ? part : make('strong', '', part.b)));
  $('release-checked').hidden = !d.checked;
  if (d.checked) $('release-checked').textContent = `Last checked ${dayAndTime(d.checked)}.`;
  // Said with aria-disabled, which run() leaves alone: it frees every button
  // when an action ends, and this one waits for the check and the minute.
  $('release-check').setAttribute('aria-disabled', String(!d.available || d.checking || d.wait > 0));
  $('release-check-label').textContent = d.checking ? 'Checking…' : d.wait > 0 ? `Check again in ${d.wait} s` : 'Check now';
  $('release-daily').checked = d.daily; $('release-daily').disabled = !d.available;
  // The update steps name the release a verified list named, and nothing else;
  // to a copy that is a release itself, only a newer one. The signature says
  // who made a release, and an old one with known faults is signed too.
  const released = releaseName.test(d.running), v = d.outcome !== 'unverified' && releaseName.test(d.latest) && (d.newer || !released) ? d.latest : '';
  $('update-release-none').hidden = Boolean(v); $('update-release-steps').hidden = !v;
  $('update-release-none').textContent = d.outcome === 'unverified' ? 'Do not update from a release until a check verifies again.' : d.outcome === 'none' ? 'No release is published yet: update from your source checkout.' : released && d.latest ? 'There is no newer release to update to.' : 'Check for releases above first: these steps name the release it finds.';
  if (v) { const [get, upgrade] = releaseCommands(v); $('update-release-name').textContent = v; $('command-release-get').textContent = get; $('command-release-upgrade').textContent = upgrade; }
  else for (const id of ['update-release-name', 'command-release-get', 'command-release-upgrade']) $(id).textContent = '';
  showUpdate(d.newer ? d.latest : '');
}
async function loadReleases() {
  clearTimeout(releaseTimer);
  const data = await request('/api/updates');
  if (!releasesOK(data)) throw new Error('invalid releases');
  showReleases(data);
  // While a check runs, and while Check now waits, the card follows it.
  if ((data.checking || data.wait > 0) && route.name === 'installation') releaseTimer = setTimeout(() => { if (route.name === 'installation') loadReleases().catch(() => {}); }, data.checking ? 1500 : 1000);
}
$('release-check')?.addEventListener('click', () => $('release-check').getAttribute('aria-disabled') !== 'true' && void run(async () => {
  try { await request('/api/updates/check', 'POST', {}); }
  catch (error) { if (error.status !== 429) throw error; notice('Keybash checked less than a minute ago. Wait a moment.'); }
  await loadReleases();
}));
$('release-daily')?.addEventListener('change', () => {
  const on = $('release-daily').checked;
  void run(async () => {
    try { await request('/api/updates/daily', 'POST', { daily: on ? 'on' : 'off' }); notice(on ? 'The daily check is on. The first runs within ten minutes.' : 'The daily check is off.'); }
    finally { await loadReleases().catch(() => { $('release-daily').checked = !on; }); }
  });
});
// A newer release is told to administrators on Your servers and by a mark
// on Installation in the menu.
function showUpdate(v) {
  knownUpdate = role === 'admin' && releaseName.test(v) ? v : '';
  if (!$('rail-update')) return;
  $('rail-update').hidden = !knownUpdate;
  $('update-notice-text').textContent = knownUpdate ? `Keybash ${knownUpdate} is available, signed with the release key.` : '';
  $('update-notice').hidden = !knownUpdate || route.name !== 'access';
}

// ── Backups (ADR 0015) ──────────────────────────────────────────────────
// The gateway makes a copy on a schedule and when asked, reads each back
// before it counts, and keeps the newest few in its data directory. This
// page says how the last one went, changes the schedule, and downloads one.
const backupWhyWords = {
  folder: 'Keybash could not use its backup folder. It must be a folder, not a link, owned by Keybash’s service and private to it.',
  room: 'There is not enough free space on this server’s disk. Keybash leaves 512 MB free so it can always record; make some room.',
  write: 'The copy could not be written to the disk. Check the server’s disk.',
  check: 'The copy did not read back as it was written, so it was removed. Check the server’s disk.',
  store: 'Keybash could not read its database whole. Activity says what changed lately.',
  record: 'The copy could not be recorded in Activity, so it was removed. Nothing is kept unrecorded.',
};
for (const [kind, words] of Object.entries(damagedWords))
  backupWhyWords[`store-${kind}`] = `Keybash’s database is damaged: ${words} does not read. Check this server’s disk, then restore the newest copy below.`;
const backupName = /^keybash-\d{8}T\d{6}Z\.backup$/;
// The largest file a restore reads (MaxBackupFile).
const maxBackupFile = 96 * 1024 * 1024 + 4096;
let backupTimer = 0, backupFailed = false, scheduleTouched = false;
const isoOK = value => typeof value === 'string' && !Number.isNaN(Date.parse(value));
function backupsOK(d) {
  return typeof d === 'object' && d !== null && ['day', 'week', 'off'].includes(d.every) && [7, 14, 30, 90].includes(d.keep) &&
    typeof d.folder === 'string' && d.folder.length <= 4096 && typeof d.listed === 'boolean' && typeof d.making === 'boolean' &&
    (d.outcome === '' || d.outcome === 'made' || Object.hasOwn(backupWhyWords, d.outcome)) && (d.ended === '' || isoOK(d.ended)) &&
    (d.next === '' || isoOK(d.next)) && Number.isInteger(d.wait) && d.wait >= 0 && d.wait <= 60 &&
    Number.isInteger(d.blocks) && d.blocks >= 0 && Number.isInteger(d.looks) && d.looks >= 0 && Array.isArray(d.copies) && d.copies.length <= 4096 &&
    d.copies.every(c => typeof c === 'object' && c !== null && backupName.test(c.name) && isoOK(c.made) && Number.isSafeInteger(c.size) && c.size >= 0 && typeof c.ahead === 'boolean');
}
const backupWhen = dayAndTime;
// The pill and the line under the title: how the last copy went.
function backupWords(d) {
  if (d.making) return ['checking', 'Making a copy…', 'Making a copy, then reading it back to check it.'];
  if (d.outcome === 'made') {
    const made = `Made ${backupWhen(d.ended)}, read back and opened with this installation’s key.`;
    // What did not read does not stop a copy, but a disk may be failing.
    const damage = [d.blocks > 0 ? 'Part of the Activity record is damaged: it was copied as it is.' : '',
      d.looks > 0 ? 'How some people’s pages look was damaged: it was left out, and they can choose again.' : ''].filter(Boolean);
    return damage.length ? ['warn', 'Made, damage found', [made, ...damage, 'Check this server’s disk.'].join(' ')] : ['current', 'Checked', made];
  }
  // Amber, as the menu's dot and the notice: red is for a release not to take.
  if (d.outcome) return ['warn', 'Failed', `The last copy failed, ${backupWhen(d.ended)}. ${backupWhyWords[d.outcome]}`];
  if (d.copies.length) return d.copies[0].ahead ? ['unknown', 'Kept', 'The copies here are dated ahead of this server’s clock, so their age is not known.'] :
    ['current', 'Kept', `The newest copy was made ${backupWhen(d.copies[0].made)}.`];
  return ['unknown', 'No copy yet', 'No copy has been made yet.'];
}
function copyRow(copy) {
  const item = make('article', 'record backup-copy'); item.dataset.copy = copy.name;
  const tile = make('span', 'record-icon'); tile.append(glyph('archive', 'server-glyph'));
  const titles = make('div', 'record-titles');
  titles.append(make('h3', 'record-name', backupWhen(copy.made)), make('p', 'record-meta', `${copy.name} · ${bytesWord(copy.size)}${copy.ahead ? ' · dated ahead of this server’s clock, so its age is not known' : ''}`));
  const actions = make('div', 'record-actions'), button = make('button', 'ghost');
  button.type = 'button'; button.append(glyph('download', 'button-glyph'), 'Download');
  button.setAttribute('aria-label', `Download the copy of ${backupWhen(copy.made)}`);
  button.addEventListener('click', () => void run(() => downloadCopy(copy.name)));
  actions.append(button);
  item.append(tile, titles, actions);
  return item;
}
function showBackups(d) {
  const [state, pill, words] = backupWords(d);
  $('backup-pill').dataset.state = state; $('backup-pill').textContent = pill;
  $('backup-state').textContent = words;
  const next = d.every === 'off' ? 'Copies are not made on a schedule: they are off below. Back up now still makes one.' : d.next ? `The next copy is due ${backupWhen(d.next)}.` : '';
  $('backup-next').textContent = next; $('backup-next').hidden = !next;
  // aria-disabled, which run() leaves alone: it frees every button when an
  // action ends, and this one waits for the copy and the minute.
  $('backup-now').setAttribute('aria-disabled', String(d.making || d.wait > 0));
  $('backup-now-label').textContent = d.making ? 'Making a copy…' : d.wait > 0 ? `Back up again in ${d.wait} s` : 'Back up now';
  // A choice being made is not taken back by the page following a copy.
  if (!scheduleTouched) { $('backup-every').value = d.every; $('backup-keep').value = String(d.keep); }
  $('backup-folder').textContent = d.folder; $('backup-where').hidden = !d.folder || !d.listed;
  $('backup-unlisted').hidden = d.listed;
  $('backup-copies').replaceChildren(...d.copies.map(copyRow));
  $('backup-copies-empty').hidden = !d.listed || d.copies.length > 0;
  showBackupFailed(Boolean(d.outcome) && d.outcome !== 'made');
}
async function loadBackups() {
  clearTimeout(backupTimer);
  const data = await request('/api/backups');
  if (!backupsOK(data)) throw new Error('invalid backups');
  if (route.name !== 'backups') return;
  showBackups(data);
  // While a copy is made, and while Back up now waits, the card follows it.
  if (data.making || data.wait > 0) backupTimer = setTimeout(() => { if (route.name === 'backups') loadBackups().catch(() => {}); }, data.making ? 1500 : 1000);
}
$('backup-now')?.addEventListener('click', () => $('backup-now').getAttribute('aria-disabled') !== 'true' && void run(async () => {
  try { await request('/api/backups/now', 'POST', {}); }
  catch (error) { if (error.status !== 429) throw error; notice('A copy was made less than a minute ago. Wait a moment.'); }
  await loadBackups();
}));
for (const id of ['backup-every', 'backup-keep']) $(id)?.addEventListener('change', () => { scheduleTouched = true; });
bind('backup-schedule', async () => {
  const every = $('backup-every').value, keep = $('backup-keep').value;
  await request('/api/backups/schedule', 'POST', { every, keep });
  scheduleTouched = false;
  notice(every === 'off' ? 'Scheduled backups are off. Back up now still makes a copy.' : `Saved: a copy every ${every}, keeping the newest ${keep}.`);
  await loadBackups();
});
// A copy is downloaded as the file it is: it opens only with the
// installation's recovery code.
async function downloadCopy(name) {
  if (!backupName.test(name)) throw new Error('invalid copy');
  const blob = await requestFile(`/api/backups/${name}/download`, maxBackupFile);
  const url = URL.createObjectURL(blob), link = document.createElement('a');
  link.href = url; link.download = name; link.rel = 'noopener';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  notice(`Downloaded ${name} (${bytesWord(blob.size)}). Keep it on another disk, apart from the recovery code.`);
}
// A failed copy is told to administrators on Your servers and by a mark on
// Backups in the menu, as a newer release is.
function showBackupFailed(failed) {
  backupFailed = role === 'admin' && failed === true;
  if (!$('rail-backup')) return;
  $('rail-backup').hidden = !backupFailed;
  $('backup-notice').hidden = !backupFailed || route.name !== 'access';
}

// ── Alerts (ADR 0024) ───────────────────────────────────────────────────
// Where alerts go, and which. The page never gets a secret back: a channel
// set up has its own saved, and an empty field keeps it. Each change asks
// for the authentication code after ten minutes; a test does not, and goes
// only to a channel saved.
const alertGroupWords = ['security', 'requests', 'health'];
const alertGroupNames = { security: 'Security', requests: 'Requests', health: 'Health' };
const alertChannelNames = { telegram: 'Telegram', mail: 'E-mail' };
// How a send ended, in fixed words; the sender never repeats what Telegram
// or a mail server said. One status reads differently on each channel.
const alertOutcomeWords = {
  sent: () => 'Delivered',
  'sent-to-some': () => 'Delivered to some: the mail server refused the other recipients',
  invalid: () => 'Not sent: the settings were refused before sending',
  'no-name': c => c === 'mail' ? 'Not sent: the mail server’s name was not found' : 'Not sent: api.telegram.org was not found. Check this server’s DNS',
  'not-public': c => c === 'mail' ? 'Not sent: the mail server’s name leads only to private or local addresses, and alerts go to public ones only' : 'Not sent: api.telegram.org led only to private or local addresses',
  unreachable: c => `Not sent: ${c === 'mail' ? 'the mail server' : 'Telegram'} could not be reached, or gave no answer Keybash could use in time`,
  untrusted: c => `Not sent: ${c === 'mail' ? 'the mail server’s' : 'Telegram’s'} certificate did not verify for its name`,
  'no-tls': () => 'Not sent: the mail server does not offer STARTTLS. Try port 465',
  'no-password': () => 'Not sent: the mail server does not take a username and password',
  'sign-in-refused': c => c === 'mail' ? 'Not sent: the mail server refused the username or password' : 'Not sent: Telegram refused the bot token',
  'sender-refused': () => 'Not sent: the mail server refused the From address',
  'recipient-refused': c => c === 'mail' ? 'Not sent: the mail server refused every recipient' : 'Not sent: Telegram refused the chat. Is the bot in it?',
  refused: c => `Not sent: ${c === 'mail' ? 'the mail server' : 'Telegram'} refused the message`,
  busy: c => `Not sent: ${c === 'mail' ? 'the mail server' : 'Telegram'} asked Keybash to wait`,
  unavailable: () => 'Not sent: the sender did not answer. On the server, check that keybash-alerts.socket is running',
};
const alertDelivered = outcome => outcome === 'sent' || outcome === 'sent-to-some';
// Why a send was not delivered, as a sentence of its own.
const alertWhy = send => alertOutcomeWords[send.outcome](send.channel).replace(/^(Not sent|Delivered to some): /, '').replace(/^./, c => c.toUpperCase());
let alertTimer = 0, alertView = null, alertTesting = null, alertsFailed = false;
const alertChatOK = value => typeof value === 'string' && /^(-?[1-9][0-9]{0,19}|@[A-Za-z][A-Za-z0-9_]{4,31})$/.test(value);
const alertTextOK = (value, limit) => typeof value === 'string' && value.length > 0 && value.length <= limit;
function alertsOK(d) {
  return typeof d === 'object' && d !== null && typeof d.available === 'boolean' && typeof d.unread === 'boolean' && typeof d.testing === 'boolean' && typeof d.failed === 'boolean' &&
    (d.telegram === null || typeof d.telegram === 'object' && alertChatOK(d.telegram.chat)) &&
    (d.mail === null || typeof d.mail === 'object' && alertTextOK(d.mail.server, 253) && [465, 587].includes(d.mail.port) && alertTextOK(d.mail.username, 256) &&
      alertTextOK(d.mail.from, 254) && Array.isArray(d.mail.to) && d.mail.to.length >= 1 && d.mail.to.length <= 10 && d.mail.to.every(to => alertTextOK(to, 254))) &&
    typeof d.groups === 'object' && d.groups !== null && alertGroupWords.every(group => typeof d.groups[group] === 'boolean') &&
    Number.isInteger(d.wait) && d.wait >= 0 && d.wait <= 24 * 60 * 60 && Array.isArray(d.failing) && d.failing.every(c => Object.hasOwn(alertChannelNames, c)) &&
    Array.isArray(d.sends) && d.sends.length <= 20 && d.sends.every(s => typeof s === 'object' && s !== null && isoOK(s.time) && Object.hasOwn(alertChannelNames, s.channel) &&
      (s.test === undefined || s.test === true) && Object.hasOwn(alertOutcomeWords, s.outcome));
}
// One send as a quiet row: how it ended, on which channel, and when.
function sendRow(send) {
  const item = make('article', 'record alert-send'), ok = alertDelivered(send.outcome);
  item.dataset.outcome = ok ? 'delivered' : 'failed'; item.dataset.channel = send.channel;
  const tile = make('span', 'record-icon'); tile.append(glyph(send.channel, 'server-glyph'));
  const titles = make('div', 'record-titles'), name = make('h3', 'record-name', ok ? 'Delivered' : 'Not delivered');
  if (send.test) name.append(' ', make('span', 'record-badge', 'Test'));
  titles.append(name, make('p', 'record-meta', `${alertChannelNames[send.channel]} · ${backupWhen(send.time)}`));
  if (!ok || send.outcome === 'sent-to-some') titles.append(make('p', 'record-meta alert-why', `${alertWhy(send)}.`));
  item.append(tile, titles);
  return item;
}
// A channel's card: its mark, where alerts go, and what can be done.
function showChannel(d, channel) {
  const set = d[channel], failing = d.failing.includes(channel), last = d.sends.find(s => s.channel === channel);
  const [state, pill] = d.unread ? ['warn', 'Not read'] : !set ? ['unknown', 'Off'] : failing ? ['warn', 'Last send failed'] : ['current', 'On'];
  $(`${channel}-pill`).dataset.state = state; $(`${channel}-pill`).textContent = pill;
  let words = channel === 'telegram' ? 'Alerts can go to a chat, a group or a channel, through a bot you make.' : 'Alerts can go to one to ten addresses, through a mail server you name.';
  if (set) words = channel === 'telegram' ? `Alerts go to the chat ${set.chat}.` : `Alerts go to ${set.to.join(', ')}, from ${set.from}, through ${set.server} on port ${set.port}.`;
  if (set && failing && last && !alertDelivered(last.outcome)) words += ` The last send failed. ${alertWhy(last)}.`;
  $(`${channel}-state`).textContent = words;
  $(`${channel}-set`).textContent = set ? 'Change' : 'Set up';
  $(`${channel}-test`).hidden = $(`${channel}-off`).hidden = !set;
  // aria-disabled, which run() leaves alone: a test waits for the one on
  // its way, for ten seconds after the last, and once twenty went in a day.
  const waiting = d.testing || d.wait > 0;
  $(`${channel}-test`).setAttribute('aria-disabled', String(waiting));
  $(`${channel}-test-label`).textContent = d.testing && alertTesting?.channel === channel ? 'Sending…' : d.wait > 0 && !d.testing ? `Test again in ${d.wait > 60 ? waitWords(d.wait) : `${d.wait} s`}` : 'Send a test';
  for (const id of [`${channel}-set`, `${channel}-off`]) $(id).setAttribute('aria-disabled', String(!d.available || d.unread));
}
function showAlerts(d) {
  $('alerts-unavailable').hidden = d.available; $('alerts-unread').hidden = !d.unread;
  showChannel(d, 'telegram'); showChannel(d, 'mail');
  for (const group of alertGroupWords) { $(`group-${group}`).checked = d.groups[group]; $(`group-${group}`).disabled = !d.available || d.unread; }
  // Just me (ADR 0021) has nobody to ask for access.
  $('group-requests-row').hidden = personal();
  $('alert-sends').replaceChildren(...d.sends.map(sendRow));
  $('alert-sends-empty').hidden = d.sends.length > 0;
  $('alert-example').textContent = `Keybash (${location.hostname}): a request for access waits for an answer. 2 since 14:02.\nOpen: ${location.origin}/requests`;
  showAlertsFailed(d.failed);
}
// A test that ended says how, where the person is looking.
const sendKey = send => send ? `${send.time} ${send.channel} ${send.test === true}` : '';
function sayTested(d) {
  if (!alertTesting || d.testing) return;
  const { channel, before } = alertTesting, ended = d.sends.find(s => s.channel === channel && s.test);
  alertTesting = null;
  if (!ended || sendKey(ended) === before) return;
  const where = channel === 'mail' ? 'Look in the inbox' : 'Look in the chat';
  notice(alertDelivered(ended.outcome) ? `The test message was delivered${ended.outcome === 'sent-to-some' ? ' to some recipients' : ''}. ${where}.` :
    `The test message was not delivered. ${alertWhy(ended)}.`);
}
async function loadAlerts() {
  clearTimeout(alertTimer);
  const data = await request('/api/alerts');
  if (!alertsOK(data)) throw new Error('invalid alerts');
  if (route.name !== 'alerts') return;
  alertView = data; showAlerts(data); sayTested(data);
  // While a test is on its way, and while the next must wait, the cards follow.
  if (data.testing || data.wait > 0) alertTimer = setTimeout(() => { if (route.name === 'alerts') loadAlerts().catch(() => {}); }, data.testing ? 1500 : data.wait > 60 ? 60000 : 1000);
}
for (const channel of ['telegram', 'mail']) {
  $(`${channel}-test`)?.addEventListener('click', () => $(`${channel}-test`).getAttribute('aria-disabled') !== 'true' && void run(async () => {
    const before = sendKey(alertView?.sends.find(s => s.channel === channel && s.test));
    try { await request('/api/alerts/test', 'POST', { channel }); }
    catch (error) {
      if (error.status === 429) notice(error.wait > 10 ? `Twenty test messages went out in the last 24 hours, the most Keybash sends. The next can go in ${waitWords(error.wait)}. Alerts still go out as usual.` : 'A test is on its way, or one went less than ten seconds ago. Wait a moment.');
      else if (error.status === 409) notice(`${alertChannelNames[channel]} is not set up any more. The card shows it as it is now.`);
      else throw error;
      await loadAlerts(); return;
    }
    alertTesting = { channel, before };
    await loadAlerts();
  }));
  $(`${channel}-set`)?.addEventListener('click', () => { if ($(`${channel}-set`).getAttribute('aria-disabled') !== 'true') (channel === 'telegram' ? openTelegram : openMail)(); });
  $(`${channel}-off`)?.addEventListener('click', () => {
    const set = alertView?.[channel];
    if (!set || busy || $(`${channel}-off`).getAttribute('aria-disabled') === 'true') return;
    askConfirm(`${channel}off`, { channel, name: channel === 'telegram' ? `The chat ${set.chat}` : set.to.join(', ') });
  });
  $(`${channel}-cancel`)?.addEventListener('click', () => $(`${channel}-dialog`).close());
}
// The first channel saved starts alerts from that moment: nothing that
// happened before is sent.
const alertsFrom = () => !alertView?.telegram && !alertView?.mail ? ' Alerts start from now: nothing that happened before is sent.' : '';
function openTelegram() {
  if (busy || !alertView?.available) return;
  const set = alertView.telegram; dialogNotice('');
  $('telegram-chat').value = set?.chat ?? ''; $('telegram-token').value = ''; $('telegram-token').required = !set;
  $('telegram-token-hint').textContent = set ? 'A token is saved. Leave this empty to keep it, or paste a new one.' : 'As @BotFather gave it. Once saved, it is never shown again.';
  $('telegram-dialog').showModal(); $('telegram-chat').focus();
}
bind('telegram-form', async () => {
  const chat = $('telegram-chat').value.trim(), token = $('telegram-token').value.trim(), from = alertsFrom();
  $('telegram-token').value = '';
  try { await request('/api/alerts/telegram', 'POST', { chat, token }); }
  catch (error) { throw error.status === 400 ? Object.assign(new Error('refused'), { status: 'alert-telegram' }) : error; }
  $('telegram-dialog').close(); await loadAlerts();
  notice(`Saved: alerts go to Telegram.${from} Send a test to check it.`);
});
function openMail() {
  if (busy || !alertView?.available) return;
  const set = alertView.mail; dialogNotice('');
  $('mail-server').value = set?.server ?? ''; $('mail-port').value = String(set?.port ?? 587); $('mail-username').value = set?.username ?? '';
  $('mail-password').value = ''; mailPassword();
  $('mail-from').value = set?.from ?? ''; $('mail-to').value = set?.to.join('\n') ?? '';
  $('mail-dialog').showModal(); $('mail-server').focus();
}
// The saved password stays with its server, port and username (ADR 0034):
// another one asks for a password before anything is sent.
function mailPassword() {
  const set = alertView?.mail, same = set && $('mail-server').value.trim().toLowerCase() === set.server && $('mail-port').value === String(set.port) && $('mail-username').value.trim() === set.username;
  $('mail-password').required = !same;
  $('mail-password-hint').textContent = same ? 'A password is saved. Leave this empty to keep it, or type a new one.' :
    set ? 'The saved password stays with its server, port and username. Type the password for these.' : 'Sent only over TLS. Once saved, it is never shown again.';
}
for (const id of ['mail-server', 'mail-port', 'mail-username']) $(id)?.addEventListener('input', mailPassword);
bind('mail-form', async () => {
  const value = { server: $('mail-server').value.trim(), port: $('mail-port').value, username: $('mail-username').value.trim(), password: $('mail-password').value,
    from: $('mail-from').value.trim(), to: $('mail-to').value }, from = alertsFrom();
  $('mail-password').value = '';
  try { await request('/api/alerts/mail', 'POST', value); }
  catch (error) {
    // Somebody else changed the server meanwhile: the sheet asks for the password.
    if (error.status === 409) { await loadAlerts().catch(() => {}); mailPassword(); }
    throw error.status === 400 || error.status === 409 ? Object.assign(new Error('refused'), { status: error.status === 409 ? 'alert-password' : 'alert-mail' }) : error;
  }
  $('mail-dialog').close(); await loadAlerts();
  notice(`Saved: alerts go by e-mail.${from} Send a test to check it.`);
});
for (const channel of ['telegram', 'mail']) $(`${channel}-dialog`)?.addEventListener('close', () => { clearInputs(); });
// A group on or off is sent with the others as they are.
for (const group of alertGroupWords) $(`group-${group}`)?.addEventListener('change', () => {
  const on = $(`group-${group}`).checked, groups = Object.fromEntries(alertGroupWords.map(g => [g, $(`group-${g}`).checked ? 'on' : 'off']));
  void run(async () => {
    try { await request('/api/alerts/groups', 'POST', groups); notice(on ? `${alertGroupNames[group]} alerts are on.` : `${alertGroupNames[group]} alerts are off: nothing of this group is sent.`); }
    finally { await loadAlerts().catch(() => { $(`group-${group}`).checked = !on; }); }
  });
});
// A send that failed marks Alerts in the menu, for administrators only,
// until that channel delivers or is turned off.
function showAlertsFailed(failed) {
  alertsFailed = role === 'admin' && failed === true;
  if ($('rail-alerts')) $('rail-alerts').hidden = !alertsFailed;
}

// ── Pages ────────────────────────────────────────────────────────────────
// What each page leaves unsaid is in docs/GUIDE.md; the bar links to the
// page's own section.
const guideHome = 'https://github.com/denyfirst/keybash/blob/main/docs/GUIDE.md';
// One document, a page per path: the path picks what a ready session sees.
// A server's and a person's own pages sit under their lists.
const pages = {
  access: { path: '/', panel: 'access-panel', title: 'Your servers', lead: 'Open one, and Keybash signs you in. Sessions and typed commands are recorded.', guide: 'your-servers' },
  files: { path: '/files', panel: 'files-panel', title: 'Files', lead: 'Move files to and from your servers, in the browser. Each server shows what it allows.', guide: 'files' },
  servers: { path: '/servers', panel: 'servers-panel', title: 'Servers', lead: 'Each server and its accounts.', guide: 'servers' },
  server: { under: 'servers', panel: 'server-panel', title: 'Server', lead: '', guide: 'a-servers-page' },
  accounts: { path: '/accounts', panel: 'accounts-panel', title: 'Accounts', lead: 'The names people sign in to servers as, each with the key or password Keybash keeps for it.', guide: 'accounts' },
  serveraccount: { under: 'accounts', panel: 'account-view-panel', title: 'Account', lead: '', guide: 'an-accounts-page' },
  users: { path: '/users', panel: 'users-panel', title: 'People', lead: 'Who signs in to Keybash, and where.', guide: 'people' },
  person: { under: 'users', panel: 'person-panel', title: 'Person', lead: '', guide: 'people' },
  account: { path: '/account', panel: 'account-panel', title: 'Your account', lead: 'Your password, authenticator, recovery codes and passkeys.', guide: 'your-account' },
  installation: { path: '/installation', panel: 'installation-panel', title: 'Installation', lead: 'What this copy runs, and how to update it.', guide: 'installation' },
  backups: { path: '/backups', panel: 'backups-panel', title: 'Backups', lead: 'Copies of everything Keybash keeps, made on this server and checked.', guide: 'backups' },
  alerts: { path: '/alerts', panel: 'alerts-panel', title: 'Alerts', lead: 'A message by Telegram or e-mail when something needs you. Activity holds the details.', guide: 'alerts' },
  sessions: { path: '/sessions', panel: 'sessions-panel', title: 'Sessions', lead: 'Who is connected now, and to what.', guide: 'sessions' },
  requests: { path: '/requests', panel: 'requests-panel', title: 'Requests', lead: 'Requests for access: one person, one account, for a time.', guide: 'requests' },
  activity: { path: '/activity', panel: 'activity-panel', title: 'Activity', lead: 'Who did what, where and when. Nobody can change or remove it here.', guide: 'activity' },
};
// Which pages each role sees; the first is where a role lands. The server
// refuses the rest whatever the page shows.
const access = { user: ['access', 'files', 'account'], approver: ['access', 'files', 'requests', 'account'],
  admin: ['access', 'files', 'servers', 'server', 'accounts', 'serveraccount', 'users', 'person', 'requests', 'sessions', 'activity', 'backups', 'alerts', 'installation', 'account'],
  auditor: ['servers', 'server', 'accounts', 'serveraccount', 'requests', 'sessions', 'activity', 'account'] };
const route = { name: '', id: '' };
function pageOf(path) {
  for (const [name, page] of Object.entries(pages)) if (page.path === path) return { name, id: '' };
  const detail = /^\/(servers|users|accounts)\/([a-f0-9]{32})$/.exec(path);
  if (detail) return { name: { servers: 'server', users: 'person', accounts: 'serveraccount' }[detail[1]], id: detail[2] };
  return { name: 'access', id: '' };
}
// Every page has its own way through the room drawn behind it. The drawing says
// which way, end and lit server are a page's, and which racks would stand in
// front of its way; keybash.css draws the change.
function showWay(page) {
  for (const part of document.querySelectorAll('.backdrop-room [data-way]')) part.classList.toggle('shown', part.dataset.way === page);
  for (const rack of document.querySelectorAll('.backdrop-room [data-off]')) rack.classList.toggle('rack-off', rack.dataset.off.split(' ').includes(page));
}
function showPage(ready) {
  // Without servers there is nothing to connect to or manage.
  // Just me (ADR 0021) leaves the team pages out of the menu.
  const allowed = access[role].filter(key => (!['access', 'files', 'servers', 'server', 'accounts', 'serveraccount', 'requests', 'sessions'].includes(key) || remoteEnabled) &&
    !(personal() && ['users', 'person', 'requests', 'sessions'].includes(key)));
  let { name, id } = pageOf(location.pathname);
  if (!allowed.includes(name)) { name = allowed[0]; id = ''; }
  route.name = name; route.id = id;
  const page = pages[name], rail = page.under ?? name;
  // The alarm may stay up from the page before: its way to Servers shows on
  // every other page as soon as that page does.
  $('attention-open').hidden = rail === 'servers';
  if ($('update-notice')) $('update-notice').hidden = !ready || !knownUpdate || name !== 'access';
  if ($('certificate-notice')) $('certificate-notice').hidden = !ready || !knownCertificate || name !== 'access';
  if ($('backup-notice')) $('backup-notice').hidden = !ready || !backupFailed || name !== 'access';
  if (name !== 'backups') scheduleTouched = false;
  for (const [key, each] of Object.entries(pages)) $(each.panel).hidden = !ready || key !== name;
  document.querySelectorAll('.rail-item').forEach(item => {
    if (item.dataset.page === rail) item.setAttribute('aria-current', 'page'); else item.removeAttribute('aria-current');
    item.hidden = !allowed.includes(item.dataset.page);
  });
  showWay(rail);
  // In a menu that scrolls, the current page stays in view.
  document.querySelector('.rail-item[aria-current="page"]')?.scrollIntoView({ block: 'nearest' });
  $('invite-person').hidden = !ready || name !== 'users'; $('add-server').hidden = true; $('new-folder').hidden = true; $('new-account').hidden = true; /* shown once the page knows it can add */
  const back = $('back-link');
  back.hidden = !ready || !page.under;
  if (page.under) { back.replaceChildren(glyph('back', 'button-glyph'), pages[page.under].title); back.href = pages[page.under].path; back.dataset.page = ''; }
  $('topbar-page').textContent = $('rail-page').textContent = ready ? pages[rail].title : 'Sign-in';
  $('lead').textContent = ready ? page.lead : ''; $('lead').hidden = !ready || !page.lead && !page.under;
  // The guide's section for this page: the reasons the page leaves out.
  $('guide').href = `${guideHome}#${ready ? page.guide : 'your-servers'}`; $('guide').hidden = !ready;
  if (ready) { $('heading').textContent = page.title; document.title = `Keybash · ${page.title}`; }
  return name;
}
// The page's data, for the page now shown.
async function loadPage() {
  const page = route.name;
  if (page === 'access') await loadAccess();
  else if (page === 'files') await loadDrives();
  else if (page === 'servers') await loadServers();
  else if (page === 'server') await loadServerPage(route.id);
  else if (page === 'accounts') await loadAccounts();
  else if (page === 'serveraccount') await loadAccountPage(route.id);
  else if (page === 'users') await loadUsers();
  else if (page === 'person') await loadPersonPage(route.id);
  else if (page === 'installation') await loadInstallation();
  else if (page === 'backups') await loadBackups();
  else if (page === 'alerts') await loadAlerts();
  else if (page === 'sessions') await loadSessions();
  else if (page === 'requests') await loadRequests();
  else if (page === 'activity') { paintActivityTabs(true); await loadActivity(); }
  else if (page === 'account') await loadPasskeys();
  if (!['servers', 'server'].includes(page) && role === 'admin' && remoteEnabled) void checkAttention();
  if (page !== 'requests' && ['admin', 'approver'].includes(role) && remoteEnabled && !personal()) void checkRequests();
}
// A sheet acts on what its page showed, so it closes with the page. A one-time
// code stays: it says whose it is, and is shown only this once.
function leaveSheets() { document.querySelectorAll('dialog[open]:not(#code-dialog)').forEach(dialog => dialog.close()); }
// Moving between pages keeps the document: the address changes, the page
// shows, and its data loads.
async function go(path) {
  leaveSheets();
  if (location.pathname !== path) history.pushState(null, '', path);
  showPage(true); window.scrollTo(0, 0); inUse();
  await loadPage();
}
document.addEventListener('click', event => {
  const link = event.target.closest?.('a[data-page], .rail-item');
  if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.target) return;
  const url = new URL(link.href, location.href);
  if (url.origin !== location.origin || document.body.dataset.stage !== 'ready') return;
  event.preventDefault(); setMenu(false);
  if (codesShown()) { codesFirst(); return; }
  move(() => go(url.pathname));
});
window.addEventListener('popstate', () => { if (codesShown()) codesFirst(); else if (document.body.dataset.stage === 'ready') { leaveSheets(); showPage(true); inUse(); move(loadPage); } });
// The person opened a page, which starts the fifteen minutes again. Pages say
// so themselves: a page load needs the cookie alone, so it counts for nothing
// (ADR 0032), and neither do the questions pages ask on their own. A session
// that ended is told by what the page asks next.
function inUse() { void request('/api/session/use', 'POST').catch(() => {}); }
async function loadAccount() {
  const data = await request('/api/session');
  if (typeof data?.username !== 'string' || !/^[a-z0-9._-]{1,64}$/.test(data.username) || typeof data.csrf !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(data.csrf) || !['enroll', 'challenge', 'ready'].includes(data.stage) || !Object.hasOwn(access, data.role)) throw new Error('invalid session');
  // The mode, said to administrators only (ADR 0021).
  if (data.mode !== undefined && (data.role !== 'admin' || !['ask', 'personal', 'team'].includes(data.mode))) throw new Error('invalid session');
  if (typeof data.passkeys !== 'boolean' || typeof data.passkeysOnly !== 'boolean' || data.passkeysOnly && !data.passkeys) throw new Error('invalid session');
  passkeysOffered = data.passkeys; if (passkeysOffered) document.body.dataset.passkeys = ''; else delete document.body.dataset.passkeys;
  passkeysOnlyMine = data.passkeysOnly;
  csrf = data.csrf; inUse(); role = data.role; myName = data.username; useMode = data.mode ?? ''; for (const id of ['account', 'account-name', 'focus-account']) $(id).textContent = data.username;
  // A new copy's administrator answers one question before anything else:
  // the page shows it alone, like the phone's setup, and cannot be skipped.
  const asking = data.stage === 'ready' && useMode === 'ask', ready = data.stage === 'ready' && !asking;
  document.body.dataset.stage = asking ? 'choose' : data.stage;
  document.querySelectorAll('.avatar').forEach(avatar => { avatar.textContent = data.username[0]; });
  remoteEnabled = data.remote === true;
  setupRequired = data.stage === 'enroll' && data.setup === true; $('setup-proof').hidden = !setupRequired; $('setup-first').hidden = role !== 'admin';
  sections.forEach(id => { $(id).hidden = true; });
  $('heading').textContent = data.stage === 'enroll' ? 'Set up your authenticator' : 'Confirm it’s you';
  showPage(ready);
  // A newer release, told to administrators only; the server says it only to them.
  if (data.update !== undefined && !releaseName.test(data.update)) throw new Error('invalid session');
  showUpdate(ready ? data.update ?? '' : '');
  // Keybash's own certificate needs someone, told to administrators only (ADR 0037).
  showCertificate(ready ? data.certificate : undefined);
  // The last backup failed, told to administrators only (ADR 0015).
  if (data.backup_failed !== undefined && data.backup_failed !== true) throw new Error('invalid session');
  showBackupFailed(ready && data.backup_failed === true);
  // A channel's last alert was not delivered (ADR 0024), told to administrators only.
  if (data.alerts_failed !== undefined && data.alerts_failed !== true) throw new Error('invalid session');
  showAlertsFailed(ready && data.alerts_failed === true);
  $(ready ? 'vault' : asking ? 'choose' : data.stage).hidden = false; document.body.dataset.loaded = '';
  // The code is typed at once, with no click into the field first.
  if (data.stage === 'challenge') { codeMode($('challenge'), 'phone'); $('factor-code').focus(); }
  if (asking) { showChoice(); return; }
  if (data.stage !== 'ready') return;
  // Who "you" is, to mark yourself among people.
  if (role === 'admin') { try { self = (await loadPeople()).self; } catch { self = ''; } }
  await loadPage();
}

// ── Just me or a team (ADR 0021) ─────────────────────────────────────────
// Asked once, with nothing picked for them; Continue waits for an answer. It
// is marked, not disabled: every button comes back on after an action.
function showChoice() {
  $('heading').textContent = 'Who will use this Keybash?'; document.title = 'Keybash · Who will use it?';
  document.querySelectorAll('input[name="use-mode"]').forEach(input => { input.checked = false; });
  chosen();
}
// Until one is picked the button asks for it; then it leads on.
function chosen() {
  const waiting = !document.querySelector('input[name="use-mode"]:checked');
  $('choose-done').setAttribute('aria-disabled', String(waiting)); $('choose-done').textContent = waiting ? 'Choose one to continue' : 'Continue';
}
document.querySelectorAll('input[name="use-mode"]').forEach(input => input.addEventListener('change', chosen));
click('choose-done', async () => {
  const mode = document.querySelector('input[name="use-mode"]:checked')?.value;
  if (!['personal', 'team'].includes(mode)) return;
  // Answered already, as in another tab: the page shows what was chosen.
  try { await request('/api/mode/choose', 'POST', { mode }); } catch (error) { if (error.status !== 409) throw error; }
  await loadAccount();
});

// A sign-in that finds no place left has changed nothing.
const noPlace = error => error.status === 409 ? Object.assign(error, { status: 'places' }) : error;
bind('signin', async () => {
  const username = $('username').value, password = $('password').value; clearInputs();
  try { await request('/api/session', 'POST', { username, password }); }
  catch (error) { throw error.status === 401 ? Object.assign(new Error('refused'), { status: 'signin' }) : noPlace(error); }
  location.replace('/');
});
bind('bootstrap', async () => {
  const code = pastedCode('setup-code'), username = $('setup-user').value.trim(), password = $('setup-password').value; clearInputs();
  await request('/api/bootstrap', 'POST', { code, username, password }); location.replace('/');
});
// An invited person chooses their password with the code, then sets up their authenticator.
bind('claim', async () => {
  const code = pastedCode('claim-code'), username = $('claim-user').value.trim(), password = $('claim-password').value, confirm = $('claim-confirm').value; clearInputs();
  if (password !== confirm) { notice('The passwords don’t match.'); return; }
  try { await request('/api/invite', 'POST', { username, code, password }); }
  catch (error) { throw error.status === 401 ? Object.assign(new Error('invite'), { status: 'invite' }) : noPlace(error); }
  location.replace('/');
});
// Someone who forgot their password sets a new one with their administrator's
// code and the code on their phone, which also signs them in.
bind('recover', async () => {
  const code = pastedCode('recover-code'), factor = $('recover-phone-code').value.replace(/\s/g, ''), username = $('recover-user').value.trim(), password = $('recover-password').value, confirm = $('recover-confirm').value; clearInputs();
  if (password !== confirm) { notice('The passwords don’t match.'); return; }
  try { await request('/api/password-reset', 'POST', { username, code, factor, password }); }
  catch (error) { throw error.status === 401 ? Object.assign(new Error('reset'), { status: 'reset', clock: sixDigits(factor) }) : noPlace(error); }
  location.replace('/');
});
// The sign-in page shows one form at a time: sign in, accept an invite, or
// reset a forgotten password.
const signinForms = { signin: ['Sign in', 'username'], claim: ['Accept your invite', 'claim-user'], recover: ['Reset your password', 'recover-user'] };
function showForm(which) {
  clearInputs(); notice('');
  for (const name of Object.keys(signinForms)) $(name).hidden = name !== which;
  $('show-claim').hidden = $('show-recover').hidden = which !== 'signin'; $('show-signin').hidden = which === 'signin';
  $('signin-title').textContent = signinForms[which][0]; document.title = `Keybash · ${signinForms[which][0]}`;
  // The browser's list waits in the sign-in form's field only.
  if (which === 'signin') waitInField(); else void stopFieldWait();
  $(signinForms[which][1]).focus();
}
// On a phone the menu folds behind one button: it opens when asked, and
// Escape or a tap elsewhere folds it again.
function setMenu(open) {
  const toggle = $('menu-toggle'), rail = toggle?.closest('.rail');
  if (!rail) return;
  toggle.setAttribute('aria-expanded', String(open));
  if (open) rail.dataset.open = ''; else delete rail.dataset.open;
}
$('menu-toggle')?.addEventListener('click', () => setMenu($('menu-toggle').getAttribute('aria-expanded') !== 'true'));
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && $('menu-toggle')?.getAttribute('aria-expanded') === 'true') { setMenu(false); $('menu-toggle').focus(); }
});
document.addEventListener('click', event => { if (!event.target.closest?.('.rail')) setMenu(false); });
// How this account's pages look: the colour scheme, one of System (the start,
// following the device), Light and Dark, and the menu open or collapsed. The
// page arrives in the saved look; a change shows at once and is kept with the
// account on the server, never in the browser. Saves go one after another,
// each with the look as it is when it goes. The bar and the phone's menu each
// hold the three choices, and both show the one in use.
const root = document.documentElement, schemes = ['system', 'light', 'dark'];
let saving = Promise.resolve();
function showLook() {
  const scheme = root.dataset.theme ?? 'system';
  for (const input of document.querySelectorAll('.scheme input')) input.checked = input.value === scheme;
  const collapse = $('rail-collapse'), collapsed = root.dataset.menu === 'collapsed';
  collapse?.setAttribute('aria-expanded', String(!collapsed));
  collapse?.setAttribute('aria-label', collapsed ? 'Expand the menu' : 'Collapse the menu');
}
function changeLook(change) {
  change(); showLook();
  saving = saving.then(() => request('/api/preferences', 'POST', { theme: root.dataset.theme ?? 'system', menu: root.dataset.menu ?? 'open' }))
    .catch(() => notice('The look was not saved: it lasts until you leave this page.'));
}
for (const input of document.querySelectorAll('.scheme input')) {
  input.addEventListener('change', () => {
    if (!input.checked || !schemes.includes(input.value)) return;
    const option = input.closest('.scheme-option');
    option.dataset.turning = ''; setTimeout(() => { delete option.dataset.turning; }, 450);
    changeLook(() => { if (input.value === 'system') delete root.dataset.theme; else root.dataset.theme = input.value; });
  });
}
$('rail-collapse')?.addEventListener('click', () => changeLook(() => { if (root.dataset.menu === 'collapsed') delete root.dataset.menu; else root.dataset.menu = 'collapsed'; }));
// A folded menu names a page beside its icon, placed against the window: the
// middle of the item pointed at or focused.
function placePeek(event) {
  const item = event.target.closest?.('.rail-item, #logout');
  if (!item) return;
  const box = item.getBoundingClientRect();
  item.style.setProperty('--peek', `${Math.round(box.top + box.height / 2)}px`);
}
document.querySelector('.rail-menu')?.addEventListener('pointerover', placePeek);
document.querySelector('.rail-menu')?.addEventListener('focusin', placePeek);
showLook();
// Cards or List: how the Servers page lays out its servers, kept with the
// account like the look and arriving with the page. It changes at once; both
// hold the same servers, and Find and the folders work the same in each.
function showServerView() {
  const list = root.dataset.servers === 'list';
  for (const button of document.querySelectorAll('#server-view .segment')) button.setAttribute('aria-pressed', String((button.dataset.view === 'list') === list));
}
for (const button of document.querySelectorAll('#server-view .segment')) {
  button.addEventListener('click', () => {
    const view = button.dataset.view;
    if (view !== 'list' && view !== 'cards' || view === (root.dataset.servers === 'list' ? 'list' : 'cards')) return;
    if (view === 'list') root.dataset.servers = 'list'; else delete root.dataset.servers;
    showServerView(); paintServerList(serverList); applyFind('server');
    saving = saving.then(() => request('/api/preferences/servers', 'POST', { view }))
      .catch(() => notice('The view was not saved: it lasts until you leave this page.'));
  });
}
showServerView();
$('show-claim')?.addEventListener('click', () => showForm('claim'));
$('show-recover')?.addEventListener('click', () => showForm('recover'));
$('show-signin')?.addEventListener('click', () => showForm('signin'));
document.querySelectorAll('input[name=reset-kind]').forEach(input => input.addEventListener('change', chooseReset));
$('reset-cancel')?.addEventListener('click', () => $('reset-dialog').close());
$('reset-dialog')?.addEventListener('close', () => { pendingPerson = null; });
bind('reset-form', async () => {
  const person = pendingPerson, kind = document.querySelector('input[name=reset-kind]:checked')?.value;
  if (!person || !Object.hasOwn(resetKinds, kind)) return;
  let reply; had = hadWords(person);
  try { reply = await request(`/api/users/${person.id}/${resetKinds[kind].path}`, 'POST', {}); }
  catch (error) { throw error.status === 409 ? Object.assign(new Error('conflict'), { status: kind !== 'password' ? 'last-admin' : person.passkeysOnly ? 'uses-passkeys-only' : 'no-phone' }) : error; }
  $('reset-dialog').close(); await reloadPersonOrList(person.id); showCode(reply?.code, person.username, resetKinds[kind].dialog); notice(resetKinds[kind].done(person.username));
});
$('invite-person')?.addEventListener('click', () => {
  if (busy) return;
  $('invite-form').reset(); dialogNotice(''); $('invite-dialog').showModal(); $('invite-name').focus();
});
$('invite-cancel')?.addEventListener('click', () => $('invite-dialog').close());
bind('invite-form', async () => {
  const username = $('invite-name').value, chosen = document.querySelector('input[name=invite-role]:checked')?.value;
  if (!Object.hasOwn(roleWords, chosen)) return;
  let made;
  try { made = await request('/api/users', 'POST', { username, role: chosen }); }
  catch (error) { throw error.status === 409 ? Object.assign(new Error('taken'), { status: 'taken' }) : error; }
  if (!idOK(made?.id)) throw new Error('invalid invite');
  $('invite-dialog').close(); await loadUsers(); showCode(made.code, username, 'invite');
});
$('role-cancel')?.addEventListener('click', () => $('role-dialog').close());
$('role-dialog')?.addEventListener('close', () => { pendingPerson = null; });
bind('role-form', async () => {
  const person = pendingPerson, chosen = document.querySelector('input[name=person-role]:checked')?.value;
  if (!person || !Object.hasOwn(roleWords, chosen)) return;
  if (chosen !== person.role) {
    try { await request(`/api/users/${person.id}/role`, 'POST', { role: chosen }); }
    catch (error) { throw error.status === 409 ? Object.assign(new Error('last-admin'), { status: 'last-admin' }) : error; }
  }
  $('role-dialog').close(); await reloadPersonOrList(person.id);
  if (chosen !== person.role) notice(`${person.username} is now ${roleNames[chosen]}${chosen === 'auditor' ? ', and on no server account' : ''}, from their next sign-in.`);
});
click('copy-code', () => copy('person-code', $('copy-code')));
$('close-code')?.addEventListener('click', () => $('code-dialog').close());
$('code-dialog')?.addEventListener('close', () => { $('person-code').textContent = ''; });
click('begin-enroll', async () => {
  // An operator-created account proves its one-time setup code before a seed
  // is shown; a bootstrap or replacement session needs none.
  const body = setupRequired ? { setup: pastedCode('enroll-setup') } : {}; clearInputs();
  let data;
  try { data = await request('/api/mfa/enrollment', 'POST', body); }
  catch (error) { throw setupRequired && error.status === 403 ? Object.assign(new Error('setup'), { status: 'setup' }) : error; }
  setupRequired = false; $('setup-proof').hidden = true;
  if (typeof data?.secret !== 'string' || !/^[A-Z2-7]{32}$/.test(data.secret) || !qrOK(data.qr)) throw new Error('invalid seed');
  if (document.visibilityState !== 'visible') return;
  showSeed(data.secret, data.qr);
  // With a mouse, the code from the app can be typed straight away; a phone's
  // keyboard would cover the QR code, so a finger taps the boxes itself.
  if (matchMedia('(pointer: fine)').matches) $('enrollment-code').focus({ preventScroll: true });
});
bind('enrollment', async () => {
  const code = $('enrollment-code').value; clearInputs(); let codes;
  try { codes = await request('/api/mfa/confirm', 'POST', { code }); } catch (error) { throw codeRefused(noPlace(error), code); }
  await showCodes(codes);
});
bind('factor', async () => {
  const code = $('factor-code').value.trim(); clearInputs();
  try { await request('/api/mfa/verify', 'POST', { code }); }
  catch (error) { throw error.status === 429 ? Object.assign(error, { status: 'code-wait' }) : codeRefused(noPlace(error), code); }
  await loadAccount();
});
$('change-password')?.addEventListener('click', () => { if (busy) return; clearInputs(); dialogNotice(''); $('password-dialog').showModal(); $('current-password').focus(); });
$('password-cancel')?.addEventListener('click', () => $('password-dialog').close());
$('password-dialog')?.addEventListener('close', clearInputs);
bind('password-change', async () => {
  const password = $('current-password').value, next = $('new-password').value, confirm = $('confirm-password').value; clearInputs();
  if (next !== confirm) { notice('The new passwords don’t match.'); return; }
  await request('/api/password', 'POST', { password, next }); clearAll(); location.replace('/login');
});
click('reset-mfa', async () => { await request('/api/mfa/reset', 'POST', {}); await loadAccount(); });
click('regenerate-recovery', async () => { await showCodes(await request('/api/mfa/recovery', 'POST', {})); });

// ── Your passkeys (ADR 0022) ─────────────────────────────────────────────
// The list says what the server keeps: each passkey's name, whether a
// password manager syncs it, when it was added and when last used. Under an
// address the card says why there are none.
const passkeyMost = 10;
const passkeyNameOK = name => name.length > 0 && [...name].length <= 40 && !hasUnseen(name);
const passkeyOK = p => passkeyValueOK(p?.id, 1023) && typeof p.name === 'string' && passkeyNameOK(p.name) && typeof p.synced === 'boolean' && Number.isSafeInteger(p.added) && p.added > 0 && (p.used === undefined || Number.isSafeInteger(p.used) && p.used > 0);
const addedWords = seconds => dateText(new Date(seconds * 1000), true);
function passkeyRow(p) {
  const row = make('article', 'record passkey'); row.dataset.passkey = p.id;
  const tile = make('span', 'record-icon'); tile.setAttribute('aria-hidden', 'true'); tile.append(glyph('passkey', 'server-glyph'));
  const titles = make('div', 'record-titles'), kind = make('span', 'record-badge passkey-kind', p.synced ? 'Synced' : 'This device only');
  kind.title = p.synced ? 'Your password manager keeps it on all your devices.' : 'It stays on this device or security key.';
  titles.append(make('h3', 'record-name', p.name), kind, make('p', 'record-meta', `Added ${addedWords(p.added)} · ${p.used ? `last used ${momentWords(p.used)}` : 'not used yet'}`));
  const actions = make('div', 'record-actions');
  // Passkeys only keeps two: the page says so before asking.
  buttonIn(actions, 'Remove', 'ghost destructive', () => passkeysOnlyMine && passkeyCount <= 2 ? notice(errorMessage({ status: 'passkeys-kept' })) : askConfirm('passkey', { id: p.id, name: p.name }));
  row.append(tile, titles, actions);
  return row;
}
let passkeyCount = 0;
async function loadPasskeys() {
  $('passkeys-unnamed').hidden = passkeysOffered; $('passkeys-part').hidden = !passkeysOffered;
  $('account-factors').textContent = 'Signs in with a password and an authenticator app.';
  if (!passkeysOffered) { $('passkey-list').replaceChildren(); return; }
  const data = await request('/api/passkeys');
  if (!Array.isArray(data?.passkeys) || data.passkeys.length > passkeyMost || !data.passkeys.every(passkeyOK)) throw new Error('invalid passkeys');
  const count = data.passkeys.length, here = passkeysHere(), full = count >= passkeyMost, only = passkeysOnlyMine;
  passkeyCount = count;
  $('passkey-list').replaceChildren(...data.passkeys.map(passkeyRow));
  if (count) $('account-factors').textContent = only ? 'Signs in with a passkey only.' : 'Signs in with a passkey, or with a password and an authenticator app.';
  $('passkey-add').hidden = !here; $('passkey-add').setAttribute('aria-disabled', String(full));
  $('passkeys-lead').textContent = !here ? 'This browser cannot make or use passkeys. Your password and authenticator keep working.'
    : `A passkey signs you in with your fingerprint, face or device PIN${only ? '. With Passkeys only, nothing else does.' : ', in place of your password and code. Your password and authenticator keep working.'}${full ? ' Ten is the most Keybash keeps: remove one to add another.' : ''}`;
  // Passkeys only: what it does, and whether it can be turned on.
  $('passkeys-only').hidden = !here; $('passkeys-only-on').hidden = !only;
  $('passkeys-only-text').textContent = only ? 'Only your passkeys sign you in and confirm changes. Your password and authenticator stay stored, unused. Keep at least two passkeys.'
    : `Sign in with your passkeys alone. A passkey works only for this Keybash’s own name, so a fake sign-in page cannot use it, and your password and authenticator then stop signing you in.${count < 2 ? ' It needs two passkeys, so one lost device still leaves a way in.' : ''}`;
  $('passkeys-only-button').textContent = only ? 'Turn off' : 'Turn on';
  $('passkeys-only-button').setAttribute('aria-disabled', String(!only && count < 2));
}
// Passkeys only (ADR 0022, part 3) is turned on and off with a passkey in
// the same request, whatever the session proved before.
$('passkeys-only-button')?.addEventListener('click', () => {
  if (busy) return;
  if ($('passkeys-only-button').getAttribute('aria-disabled') === 'true') { notice(errorMessage({ status: 'passkeys-two' })); return; }
  const dialog = $('passkeys-only-dialog'), on = !passkeysOnlyMine;
  dialog.dataset.turn = on ? 'on' : 'off'; dialogNotice('');
  $('passkeys-only-title').textContent = on ? 'Turn on Passkeys only?' : 'Turn off Passkeys only?';
  $('passkeys-only-submit').textContent = on ? 'Turn on with a passkey' : 'Turn off with a passkey';
  dialog.showModal(); $('passkeys-only-submit').focus();
});
$('passkeys-only-cancel')?.addEventListener('click', () => $('passkeys-only-dialog').close());
bind('passkeys-only-form', async () => {
  const on = $('passkeys-only-dialog').dataset.turn === 'on';
  const options = await request('/api/reauth/passkey/options', 'POST', {});
  const fields = await passkeySign(options, options?.allow);
  try { await request('/api/passkeys/only', 'POST', { ...fields, on: on ? 'on' : 'off' }); }
  catch (error) {
    if (error.status === 409) {
      // Changed meanwhile, as from another tab, or too few passkeys for it.
      await loadAccount();
      if (passkeysOnlyMine !== on) throw Object.assign(new Error('two'), { status: 'passkeys-two' });
      $('passkeys-only-dialog').close(); notice(on ? 'Passkeys only is on.' : 'Passkeys only is off.'); return;
    }
    if (error.status !== 401) throw error;
    // Refused: five refusals in a row end the session, as wrong codes do.
    try { await request('/api/session'); } catch { clearAll(); location.replace('/login'); return; }
    throw Object.assign(new Error('refused'), { status: 'passkey-refused' });
  }
  $('passkeys-only-dialog').close();
  // Turning it on issued this session again, with a new CSRF token.
  await loadAccount();
  notice(on ? 'Passkeys only is on. Your other sessions have ended.' : 'Passkeys only is off. Your password and authenticator sign you in again.');
});
// Adding one: a name first, then the browser makes it. The name is checked
// here as the server checks it, so a passkey is never made for a name the
// server would refuse.
$('passkey-add')?.addEventListener('click', () => {
  if (busy) return;
  if ($('passkey-add').getAttribute('aria-disabled') === 'true') { notice(errorMessage({ status: 'passkey-full' })); return; }
  dialogNotice(''); $('passkey-name').value = ''; $('passkey-dialog').showModal(); $('passkey-name').focus();
});
$('passkey-cancel')?.addEventListener('click', () => $('passkey-dialog').close());
bind('passkey-form', async () => {
  const name = oneLine($('passkey-name').value);
  if (!passkeyNameOK(name)) throw Object.assign(new Error('name'), { status: 'passkey-named' });
  let options;
  try { options = await request('/api/passkeys/options', 'POST', {}); }
  catch (error) { throw error.status === 409 ? Object.assign(new Error('full'), { status: 'passkey-full' }) : error; }
  if (!passkeyValueOK(options?.challenge, 32) || !passkeyRPOK(options.rp) || !passkeyValueOK(options.handle, 32) || passkeyBytes(options.handle).length !== 32 || typeof options.name !== 'string' || !/^[a-z0-9._-]{1,64}$/.test(options.name)
    || !Array.isArray(options.exclude) || options.exclude.length >= passkeyMost || !options.exclude.every(id => passkeyValueOK(id, 1023))
    || !Array.isArray(options.algorithms) || options.algorithms.length < 1 || !options.algorithms.every(alg => [-8, -7, -257].includes(alg))) throw new Error('invalid passkey options');
  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey: {
      challenge: passkeyBytes(options.challenge), rp: { id: options.rp, name: 'Keybash' },
      user: { id: passkeyBytes(options.handle), name: options.name, displayName: options.name },
      pubKeyCredParams: options.algorithms.map(alg => ({ type: 'public-key', alg })),
      excludeCredentials: options.exclude.map(id => ({ type: 'public-key', id: passkeyBytes(id) })),
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
      attestation: 'none', timeout: 120000,
    } });
  } catch (error) { throw passkeyRefusal(error); }
  const response = credential?.response;
  if (!(response instanceof AuthenticatorAttestationResponse) || typeof response.getPublicKey !== 'function') throw Object.assign(new Error('old browser'), { status: 'passkey-old' });
  const key = response.getPublicKey();
  if (!key) throw Object.assign(new Error('no key'), { status: 'passkey-old' });
  const fields = { id: passkeyText(credential.rawId), client: passkeyText(response.clientDataJSON), auth: passkeyText(response.getAuthenticatorData()), key: passkeyText(key), algorithm: String(response.getPublicKeyAlgorithm()), name };
  try { await request('/api/passkeys', 'POST', fields); }
  catch (error) { throw error.status === 409 ? Object.assign(new Error('taken'), { status: 'passkey-taken' }) : error; }
  $('passkey-dialog').close(); await loadPasskeys(); notice(`Added ${name}. It signs you in from now on.`);
});
$('passkey-dialog')?.addEventListener('close', () => { $('passkey-name').value = ''; });

// ── Sign in with a passkey (ADR 0022) ────────────────────────────────────
// The button asks the browser at once. Where the browser can, its own list
// of passkeys also opens from the username field and waits there; it is
// asked again before its challenge's two minutes end.
let fieldWaits = false, fieldWait = null;
function stopFieldWait() {
  const waiting = fieldWait; fieldWait = null;
  if (!waiting) return Promise.resolve();
  waiting.controller.abort(); return waiting.done;
}
async function passkeySignIn(fields) {
  try { await request('/api/passkey/sign-in', 'POST', fields); }
  catch (error) { throw error.status === 401 ? Object.assign(new Error('refused'), { status: 'passkey-signin' }) : noPlace(error); }
  location.replace('/');
}
function waitInField() {
  if (!fieldWaits || fieldWait || $('signin')?.hidden !== false) return;
  const controller = new AbortController(); let timer;
  const mine = () => fieldWait?.controller === controller;
  const done = (async () => {
    try {
      const options = await request('/api/passkey/sign-in/options', 'POST', {});
      if (!mine()) return;
      timer = setTimeout(() => { if (mine()) void stopFieldWait().then(waitInField); }, 100000);
      const fields = await passkeySign(options, undefined, { mediation: 'conditional', signal: controller.signal });
      if (!mine()) return;
      fieldWait = null;
      void run(async () => { try { await passkeySignIn(fields); } catch (error) { waitInField(); throw error; } });
    } catch { if (mine()) fieldWait = null; }
    finally { clearTimeout(timer); }
  })();
  fieldWait = { controller, done };
}
click('passkey-signin-button', async () => {
  await stopFieldWait();
  try { await passkeySignIn(await passkeySign(await request('/api/passkey/sign-in/options', 'POST', {}))); }
  catch (error) { waitInField(); throw error.status === 'passkey-unused' ? Object.assign(error, { status: 'passkey-none' }) : error; }
});
click('saved-recovery', async () => { $('recovery-codes').value = ''; await loadAccount(); });
const signOut = async () => { clearInputs(); await request('/api/session', 'DELETE', {}); clearAll(); location.replace('/login'); };
for (const id of ['logout', 'focus-logout']) $(id)?.addEventListener('click', leave);
// The page comes with Sign out switched off: from here on a press is heard.
if ($('logout')) $('logout').disabled = false;
click('copy-seed', () => copy('seed', $('copy-seed'))); click('copy-recovery', () => copy('recovery-codes', $('copy-recovery')));
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') hideSeed(); });
whenAway(document, clearInputs);
window.addEventListener('pagehide', clearAll);
window.addEventListener('pageshow', event => { if (event.persisted) { clearAll(); location.reload(); } });
void run(async () => {
  if (document.body.dataset.screen === 'login') {
    const data = await request('/api/setup'); if (typeof data?.initialized !== 'boolean' || typeof data.passkeys !== 'boolean') throw new Error('invalid setup');
    $(data.initialized ? 'signin' : 'bootstrap').hidden = false; $('signin-switch').hidden = !data.initialized;
    if (!data.initialized) { $('signin-title').textContent = 'Set up Keybash'; document.title = 'Keybash · Set up'; }
    // Passkeys, where this copy offers them and this browser has them.
    passkeysOffered = data.passkeys;
    if (data.initialized && passkeysHere()) {
      $('passkey-signin').hidden = false; $('username').autocomplete = 'username webauthn';
      try { fieldWaits = await PublicKeyCredential.isConditionalMediationAvailable?.() === true; } catch { fieldWaits = false; }
      waitInField();
    }
  } else { try { await loadAccount(); } catch (error) { signedOut(error); } }
});
// The server knows no session for this page: it signs in again.
function signedOut(error) { if (error.status !== 401) throw error; clearAll(); location.replace('/login'); }
// Asked at once when the person comes back to the tab, and every half a minute:
// they may have signed out in another one, and somebody else signed in.
const atRest = () => !busy && csrf && document.visibilityState === 'visible' && !codesShown();
document.addEventListener('visibilitychange', () => { if (atRest()) void sessionNow().then(now => { if (now === 'other') startAgain(); }, () => {}); });
setInterval(() => { if (atRest()) void run(async () => { if (await sessionNow() === 'other') startAgain(); }); }, 30000);
