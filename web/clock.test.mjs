import test from 'node:test';
import assert from 'node:assert/strict';
import { clockGap, clockWords, sixDigits } from './clock.mjs';

const said = gap => clockWords(gap).match(/^The Keybash server’s clock is (.+?) this device’s\. /)?.[1] ?? '';

test('the gap is the server’s Date minus this device’s time, and nothing without a readable Date', () => {
  const now = Date.parse('Wed, 02 Dec 2026 16:20:29 GMT');
  assert.equal(clockGap('Wed, 02 Dec 2026 16:16:00 GMT', now), -269000);
  assert.equal(clockGap('Wed, 02 Dec 2026 16:21:14 GMT', now), 45000);
  for (const date of [null, undefined, '', 'yesterday', 'Wed, 99 Dec 2026 16:20:29 GMT', 42, {}]) assert.equal(clockGap(date, now), 0, String(date));
  for (const time of [NaN, Infinity, undefined]) assert.equal(clockGap('Wed, 02 Dec 2026 16:20:29 GMT', time), 0);
});

test('only six ASCII digits follow the time', () => {
  for (const code of ['123456', '000000']) assert.equal(sixDigits(code), true, code);
  for (const code of ['12345', '1234567', ' 123456', '123456 ', '12345a', '１２３４５６', '١٢٣٤٥٦', 'abcd-efgh-ijkl-mnop-qr', '', null, undefined, 123456]) assert.equal(sixDigits(code), false, String(code));
});

test('clocks under 30 seconds apart, or no number, say nothing', () => {
  for (const gap of [0, -0, 29999, -29999, NaN, Infinity, -Infinity, undefined]) assert.equal(clockWords(gap), '', String(gap));
});

test('the amount and the way', () => {
  const cases = [
    [30000, '30 seconds ahead of'], [-30000, '30 seconds behind'],
    [31900, '30 seconds ahead of'], [44100, '45 seconds ahead of'], [45000, '45 seconds ahead of'], [47400, '45 seconds ahead of'],
    [87400, '85 seconds ahead of'], [89999, '90 seconds ahead of'],
    [90000, '2 minutes ahead of'], [-250000, '4 minutes behind'], [-269000, '4 minutes behind'], [-270000, '5 minutes behind'],
    [5399000, '90 minutes ahead of'], [5400000, '2 hours ahead of'], [-10800000, '3 hours behind'],
    [129599000, '36 hours ahead of'], [129600000, '2 days ahead of'], [-172800000, '2 days behind'],
    [8.64e15, '100000000 days ahead of'],
  ];
  for (const [gap, words] of cases) assert.equal(said(gap), words, String(gap));
});

test('the whole sentence', () => {
  assert.equal(clockWords(-269000), 'The Keybash server’s clock is 4 minutes behind this device’s. Authentication codes follow the time, so while the clocks are this far apart, right codes can be refused. If this device’s time is right, an administrator needs to set the Keybash server’s clock.');
});
