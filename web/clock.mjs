// The Keybash server's clock against this device's (custody.mjs). A six-digit
// authentication code is checked against the server's clock, one 30-second
// step either side (internal/identity/factor.go): clocks 30 seconds or more
// apart refuse some right codes, and a minute or more refuses them all. A
// refused six-digit code then says how far apart the clocks are, and which
// way, from the Date of the server's latest answer, which every answer
// already carries: nothing more is asked or sent.

// clockGap is the server's Date minus this device's time, in milliseconds,
// or 0 when the Date is missing or unreadable: no evidence, no blame.
export function clockGap(date, now) {
  const at = Date.parse(typeof date === 'string' ? date : '');
  return Number.isFinite(at) && Number.isFinite(now) ? at - now : 0;
}

// Only a six-digit code follows the time; a recovery code does not.
export const sixDigits = code => typeof code === 'string' && /^\d{6}$/.test(code);

// waitWords says how long a next try waits, from a Retry-After in seconds. It
// rounds up, so a person who waits as long as it says finds the wait over; no
// number is a minute, the shortest wait there is.
export function waitWords(seconds) {
  if (!Number.isFinite(seconds) || seconds <= 60) return '1 minute';
  return seconds <= 90 * 60 ? `${Math.ceil(seconds / 60)} minutes` : `${Math.ceil(seconds / 3600)} hours`;
}

// clockWords says a gap of 30 seconds or more; anything less, or no number,
// says nothing.
export function clockWords(gap) {
  const size = Math.abs(gap) / 1000;
  if (!Number.isFinite(size) || size < 30) return '';
  // A Date has whole seconds and arrives a moment late: seconds go by fives.
  const amount = size < 90 ? `${Math.round(size / 5) * 5} seconds`
    : size < 90 * 60 ? `${Math.round(size / 60)} minutes`
      : size < 36 * 3600 ? `${Math.round(size / 3600)} hours`
        : `${Math.round(size / 86400)} days`;
  return `The Keybash server’s clock is ${amount} ${gap < 0 ? 'behind' : 'ahead of'} this device’s. Authentication codes follow the time, so while the clocks are this far apart, right codes can be refused. If this device’s time is right, an administrator needs to set the Keybash server’s clock.`;
}
