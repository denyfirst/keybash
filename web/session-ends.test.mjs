import test from 'node:test';
import assert from 'node:assert/strict';
import { gatewayTime, accountEnd, dateText, utcDateText, momentText, pillState, titleLead, warning, changeWords, readEvery } from './session-ends.mjs';

// Moments are built in this machine's own time, as the page shows them.
const at = (...parts) => new Date(...parts).getTime();
const seconds = ms => ms / 1000;
const account = 'a'.repeat(32);

test('the gateway\'s time is the middle of its Date\'s second, and nothing else', () => {
  assert.equal(gatewayTime('Thu, 03 Dec 2026 15:04:05 GMT'), Date.UTC(2026, 11, 3, 15, 4, 5) + 500);
  for (const bad of [undefined, null, 5, '', 'Thu, 3 Dec 2026 15:04:05 GMT', 'Thu, 03 Dec 2026 15:04:05 UTC', '2026-12-03T15:04:05Z', 'Thu, 03 Dec 2026 15:04:05 GMT ', 'Xyz, 03 Dec 2026 15:04:05 GMT', 'Thu, 03 Dez 2026 15:04:05 GMT', 'Thu, 03 Dec 2026 25:04:05 GMT']) {
    assert.equal(gatewayTime(bad), null, `took ${JSON.stringify(bad)}`);
  }
});

test('only this account\'s own moment is taken, and anything odd changes nothing', () => {
  const rows = [{ account: 'b'.repeat(32), until: 1 }, { account, until: 1796300000 }];
  assert.equal(accountEnd(rows, account), 1796300000);
  assert.equal(accountEnd([{ account }], account), null, 'no end is null');
  for (const [name, list, who] of [
    ['not a list', { account }, account],
    ['too long a list', Array.from({ length: 4097 }, () => ({ account })), account],
    ['another account only', [{ account: 'b'.repeat(32), until: 5 }], account],
    ['a bad account to look for', rows, 'A'.repeat(32)],
    ['an end as text', [{ account, until: '1796300000' }], account],
    ['an end of zero', [{ account, until: 0 }], account],
    ['a fractional end', [{ account, until: 1.5 }], account],
    ['an end past safe integers', [{ account, until: 2 ** 53 }], account],
    ['an end of null', [{ account, until: null }], account],
  ]) assert.equal(accountEnd(list, who), undefined, name);
});

test('the moment is the time today, and the day otherwise', () => {
  const now = at(2026, 11, 3, 9, 30);
  assert.equal(momentText(seconds(at(2026, 11, 3, 18, 0)), now), '18:00');
  assert.equal(momentText(seconds(at(2026, 11, 4, 8, 5)), now), 'Fri 4 Dec, 08:05');
  assert.equal(momentText(seconds(at(2027, 0, 2, 8, 5)), now), 'Sat 2 Jan 2027, 08:05');
  assert.equal(momentText(seconds(at(2026, 11, 3, 18, 0)), now, true), 'Thu 3 Dec, 18:00', 'the whole moment when asked');
});

test('a day is written the same everywhere, all year', () => {
  const names = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  names.forEach((name, month) => {
    assert.equal(dateText(new Date(2027, month, 3)), `3 ${name}`);
    assert.equal(dateText(new Date(2027, month, 3), true), `3 ${name} 2027`);
    assert.equal(utcDateText(Date.UTC(2027, month, 3) / 1000), `3 ${name} 2027`);
    assert.equal(utcDateText(Date.UTC(2027, month, 3, 23, 59, 59) / 1000), `3 ${name} 2027`, 'the day is UTC\'s');
  });
  // Seven days after 25 December is another year, and says so.
  assert.equal(momentText(seconds(at(2027, 0, 1, 3, 23)), at(2026, 11, 25, 3, 23), true), 'Fri 1 Jan 2027, 03:23');
});

test('the pill is quiet past the hour, amber within it, and counts seconds in the last minute', () => {
  const end = at(2026, 11, 3, 18, 0), until = seconds(end);
  for (const [left, phase, text, short] of [
    [3 * 3600e3, 'until', 'Until 18:00', '18:00'],
    [3600e3 + 1, 'until', 'Until 18:00', '18:00'],
    [19 * 3600e3, 'until', 'Until Thu 3 Dec', '3 Dec'],
    [340 * 86400e3, 'until', 'Until Thu 3 Dec 2026', '3 Dec 2026'],
    [3600e3, 'soon', 'Ends in 60 min', '60 min'],
    [23 * 60e3 - 1, 'soon', 'Ends in 23 min', '23 min'],
    [61e3, 'soon', 'Ends in 2 min', '2 min'],
    [60e3, 'soon', 'Ends in 1 min', '1 min'],
    [59.9e3, 'last', 'Ends in 59 s', '59 s'],
    [42e3, 'last', 'Ends in 42 s', '42 s'],
    [400, 'last', 'Ends in 1 s', '1 s'],
    [0, 'last', 'Ending now', 'now'],
    [-5000, 'last', 'Ending now', 'now'],
  ]) assert.deepEqual(pillState(until, end - left), { phase, text, short }, `${left} ms left`);
});

test('the title starts with what is left only in the last ten minutes', () => {
  const end = at(2026, 11, 3, 18, 0), until = seconds(end);
  assert.equal(titleLead(until, end - 600e3 - 1), '');
  assert.equal(titleLead(until, end - 600e3), '10 min left · ');
  assert.equal(titleLead(until, end - 61e3), '2 min left · ');
  assert.equal(titleLead(until, end - 30e3), '1 min left · ');
  assert.equal(titleLead(until, end), '');
});

test('the ten-minute and last-minute words are each said once', () => {
  const end = at(2026, 11, 3, 18, 0), until = seconds(end), said = new Set();
  assert.equal(warning(until, end - 600e3 - 1000, said), '', 'nothing before ten minutes');
  assert.equal(warning(until, end - 600e3, said), 'Your access to this server ends in 10 minutes, at 18:00. Save your work.');
  assert.equal(warning(until, end - 300e3, said), '', 'the ten-minute word twice');
  assert.equal(warning(until, end - 59e3, said), 'Your access to this server ends in under a minute.');
  assert.equal(warning(until, end - 10e3, said), '', 'the last-minute word twice');
  assert.equal(warning(until, end, said), '');
  // A session opened inside a window says the one it is in, and not the other.
  const late = new Set();
  assert.equal(warning(until, end - 270e3, late), 'Your access to this server ends in 5 minutes, at 18:00. Save your work.');
  const later = new Set();
  assert.equal(warning(until, end - 20e3, later), 'Your access to this server ends in under a minute.');
  assert.equal(warning(until, end - 15e3, later), '', 'the ten-minute word after the last');
  assert.equal(warning(until, end - 60e3, new Set()), 'Your access to this server ends in 1 minute, at 18:00. Save your work.', 'one minute is singular');
});

test('an end set, moved or removed while open is said, and starts its words again', () => {
  const now = at(2026, 11, 3, 15, 0), said = new Set(['ten', 'last']);
  assert.equal(changeWords(null, null, now, said), '');
  assert.equal(changeWords(1796300000, 1796300000, now, said), '');
  assert.deepEqual([...said], ['ten', 'last'], 'no change keeps what was said');
  assert.equal(changeWords(null, seconds(at(2026, 11, 3, 18, 0)), now, said), 'An administrator set an end to your access to this server: 18:00.');
  assert.equal(said.size, 0, 'a new end is warned of again');
  assert.equal(changeWords(seconds(at(2026, 11, 3, 18, 0)), seconds(at(2026, 11, 4, 9, 0)), now, said), 'An administrator moved the end of your access to this server to Fri 4 Dec, 09:00.');
  assert.equal(changeWords(seconds(at(2026, 11, 3, 18, 0)), null, now, said), 'An administrator removed the end of your access to this server.');
  // Within ten minutes it says what to do, and the ten-minute word is not said again.
  const soon = new Set();
  assert.equal(changeWords(null, seconds(now + 300e3), now, soon), `An administrator set an end to your access to this server: ${momentText(seconds(now + 300e3), now)}. Save your work.`);
  assert.equal(warning(seconds(now + 300e3), now, soon), '');
  const last = new Set();
  changeWords(null, seconds(now + 30e3), now, last);
  assert.equal(warning(seconds(now + 30e3), now, last), '', 'the last-minute word after a change inside it');
});

test('the list is read as often as Your servers reads it', () => {
  assert.equal(readEvery, 30000);
});
