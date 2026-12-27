// What a person has typed and not sent, while they look at something else
// (custody.mjs, auth.mjs). People fetch a password from another tab, or a code
// from another app on the same phone, so a page out of view keeps what is in
// its fields; but not for ever, since the person may not come back (ADR 0036).

// keepTyped is how long, in milliseconds.
export const keepTyped = 5 * 60 * 1000;

// whenAway calls forget once page has been out of view for keepTyped. A
// browser may run no timer in a hidden tab, and none runs while a computer
// sleeps, so the time is looked at again when the page comes back. A clock
// that went back meanwhile says nothing about how long it was, so that counts
// as too long.
export function whenAway(page, forget, { now = () => Date.now(), wait = (f, ms) => setTimeout(f, ms), stop = id => clearTimeout(id) } = {}) {
  let left = null, timer;
  page.addEventListener('visibilitychange', () => {
    if (page.visibilityState === 'hidden') {
      if (left !== null) return;
      left = now(); timer = wait(forget, keepTyped);
      return;
    }
    if (left === null) return;
    const away = now() - left;
    left = null; stop(timer);
    if (!(away >= 0 && away < keepTyped)) forget();
  });
}
