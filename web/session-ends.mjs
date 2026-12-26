// When the person's access to an open session's account ends (ADR 0016,
// update of 2026-12-03). A terminal, a desktop and Files show a pill that
// counts down in the gateway's time. They also say it ten minutes and one
// minute before, and when an administrator sets, moves or removes the end
// while it is open. It all comes from the list Your servers reads
// (/api/access); nothing else is asked or sent. The gateway ends the session
// at its moment whatever a page shows.

import { pageKey } from './page-key.mjs';

// The list is read again this often, as Your servers does.
export const readEvery = 30000;
// Amber within the hour, a word at ten minutes and in the last minute.
const hour = 3600000, warnAt = 600000, lastAt = 60000;
// The list is read whole: at most this much.
const listLimit = 1 << 20;

// The gateway's time from an answer's Date, which has whole seconds: the
// middle of that second, in milliseconds. Null when the Date is missing or
// not the one form HTTP gives it.
export function gatewayTime(date) {
  if (typeof date !== 'string' || !/^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(date)) return null;
  const at = Date.parse(date);
  return Number.isFinite(at) ? at + 500 : null;
}

// This account's end in the list: its moment in seconds, null when it has
// none, or undefined when the list or the account's row is not as expected,
// which changes nothing shown.
export function accountEnd(rows, account) {
  if (!Array.isArray(rows) || rows.length > 4096 || typeof account !== 'string' || !/^[a-f0-9]{32}$/.test(account)) return undefined;
  const row = rows.find(item => typeof item === 'object' && item !== null && item.account === account);
  if (!row) return undefined;
  if (row.until === undefined) return null;
  return Number.isSafeInteger(row.until) && row.until > 0 ? row.until : undefined;
}

// A moment in the viewer's own time: "18:00" on the day it is now, else
// "Thu 3 Dec, 18:00", with the year when it is not this one. Spelled out
// here, for every page, so every browser writes it the same: a browser's own
// words put a comma after the day once there is a year, and say "Sept".
const weekdays = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const two = n => String(n).padStart(2, '0');
const clock = when => `${two(when.getHours())}:${two(when.getMinutes())}`;
// A day alone: "3 Dec", or "3 Dec 2026".
export const dateText = (when, year) => `${when.getDate()} ${months[when.getMonth()]}${year ? ` ${when.getFullYear()}` : ''}`;
// A day that is the same for everyone who reads it: a certificate's last.
export const utcDateText = seconds => { const when = new Date(seconds * 1000); return `${when.getUTCDate()} ${months[when.getUTCMonth()]} ${when.getUTCFullYear()}`; };
const thisYear = (when, today) => when.getFullYear() === today.getFullYear();
const dayText = (when, today) => `${weekdays[when.getDay()]} ${dateText(when, !thisYear(when, today))}`;
const sameDay = (when, today) => when.toDateString() === today.toDateString();
export function momentText(until, now, always = false) {
  const when = new Date(until * 1000), today = new Date(now);
  return !always && sameDay(when, today) ? clock(when) : `${dayText(when, today)}, ${clock(when)}`;
}

// What the pill says, and its phase: quiet past the hour, amber within it,
// and by the second in the last minute. Past the hour it is short, the time
// today or the day otherwise; its title has the whole moment. short is the
// same beside the clock's face alone, for a bar too narrow for the words.
export function pillState(until, now) {
  const left = until * 1000 - now;
  if (left > hour) {
    const when = new Date(until * 1000), today = new Date(now);
    const at = sameDay(when, today) ? clock(when) : dateText(when, !thisYear(when, today));
    return { phase: 'until', text: `Until ${sameDay(when, today) ? at : dayText(when, today)}`, short: at };
  }
  if (left >= lastAt) { const minutes = Math.ceil(left / 60000); return { phase: 'soon', text: `Ends in ${minutes} min`, short: `${minutes} min` }; }
  if (left > 0) { const seconds = Math.max(1, Math.floor(left / 1000)); return { phase: 'last', text: `Ends in ${seconds} s`, short: `${seconds} s` }; }
  return { phase: 'last', text: 'Ending now', short: 'now' };
}

// What the tab's title starts with in the last ten minutes, else nothing.
export function titleLead(until, now) {
  const left = until * 1000 - now;
  return left > 0 && left <= warnAt ? `${Math.ceil(left / 60000)} min left · ` : '';
}

// The word due now, once each: at ten minutes, and in the last minute. A
// session opened inside either says the one it is in. said holds what was
// said for this moment.
export function warning(until, now, said) {
  const left = until * 1000 - now;
  if (left <= 0) return '';
  if (left < lastAt) {
    if (said.has('last')) return '';
    said.add('last'); said.add('ten');
    return 'Your access to this server ends in under a minute.';
  }
  if (left > warnAt || said.has('ten')) return '';
  said.add('ten');
  const minutes = Math.ceil(left / 60000);
  return `Your access to this server ends in ${minutes} minute${minutes === 1 ? '' : 's'}, at ${clock(new Date(until * 1000))}. Save your work.`;
}

// An end set, moved or removed while the session is open, in words; with a
// new end within ten minutes, what to do now. A change marks that word said.
export function changeWords(before, after, now, said) {
  if (before === after) return '';
  said.clear();
  if (after === null) return 'An administrator removed the end of your access to this server.';
  const words = before === null ? `An administrator set an end to your access to this server: ${momentText(after, now)}.`
    : `An administrator moved the end of your access to this server to ${momentText(after, now)}.`;
  const left = after * 1000 - now;
  if (left > warnAt) return words;
  said.add('ten');
  if (left < lastAt) said.add('last');
  return `${words} Save your work.`;
}

// The list, read whole within its limit, and the gateway's time it came with.
async function readAccess() {
  const response = await fetch('/api/access', { headers: { 'X-Keybash-Request': '1', 'X-Keybash-Page-Key': pageKey() }, credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) });
  if (!response.ok || response.headers.get('Content-Type') !== 'application/json; charset=utf-8') throw new Error('refused');
  const reader = response.body.getReader(), parts = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > listLimit) { await reader.cancel(); throw new Error('response limit'); }
    parts.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) { bytes.set(part, offset); offset += part.length; }
  return { rows: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), at: gatewayTime(response.headers.get('Date')) };
}

// Follows one open session's end until the session has ended:
// - pill: the bar's element, with a .session-ends-text inside, and a
//   .session-ends-short where the bar may be too narrow for the words;
// - say(text): the page's own notice;
// - lead(text): what the tab's title starts with, '' for nothing;
// - ended(): whether the session is over, which stops everything;
// - rows(list): each list read, for the page's own use (its title).
export function followEnd({ account, pill, say, lead, ended, rows = () => {} }) {
  const text = pill.querySelector('.session-ends-text'), short = pill.querySelector('.session-ends-short'), said = new Set();
  let until, gateway = null, tick = 0, read = 0, asked = 0;
  // The gateway's time now: the latest answer's, counted on by the browser's
  // monotonic clock, so a wrong clock on this device moves nothing. Until an
  // answer brings a Date of HTTP's one form there is no time, and no clock.
  const now = () => gateway.at + (performance.now() - gateway.since);
  const paint = () => {
    clearTimeout(tick);
    if (ended() || !until || !gateway) { pill.hidden = true; lead(''); return; }
    const at = now(), state = pillState(until, at);
    pill.hidden = false; pill.dataset.phase = state.phase; text.textContent = state.text;
    if (short) short.textContent = state.short;
    pill.title = `Your access to this server ends ${momentText(until, at, true)}, as an administrator set.`;
    lead(titleLead(until, at));
    const word = warning(until, at, said);
    if (word) say(word);
    tick = setTimeout(paint, 1000 - (at % 1000) + 20);
  };
  // A tab coming back reads at once, perhaps while a read is on its way: only
  // the latest read asked counts, so an older answer arriving last never
  // brings back an end, or a time, that a newer one replaced.
  const follow = async () => {
    clearTimeout(read);
    if (ended()) { paint(); return; }
    const mine = ++asked;
    try {
      const answer = await readAccess();
      if (mine !== asked) return;
      if (answer.at !== null) gateway = { at: answer.at, since: performance.now() };
      const next = gateway ? accountEnd(answer.rows, account) : undefined;
      if (next !== undefined) {
        const words = until === undefined ? '' : changeWords(until, next, now(), said);
        until = next;
        if (words && !ended()) say(words);
      }
      rows(answer.rows);
    } catch {
      // The next read tries again; what is shown stays.
      if (mine !== asked) return;
    }
    paint();
    if (!ended()) read = setTimeout(follow, readEvery);
  };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && !ended()) void follow(); });
  void follow();
}
