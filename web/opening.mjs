// The opening screen: from a session page's first paint until its session is
// there, the wordmark's stop leaves the word and goes to the server. It is in
// the page's own markup, so it shows before any script has come, however slow
// the network. The way is one line, lit as far as the page really is, and all
// of it once the server itself is awaited (data-made):
//   1  the page itself is loading;
//   2  the scripts are here, and Keybash is asked to open the session;
//   3  Keybash took it, and is reaching the server;
//   4  the server let the account in, and its first picture is awaited.
// It holds nothing back: it takes no clicks or keys, the session under it is
// live at once, and it leaves the moment there is something to see. It comes
// back with the session's end, over the reason: in red when the session never
// started, at the server, or at our own stop when it never got past Keybash;
// and with the stop on its way home when it did start. Of a session whose
// connection was lost, the stop at home is red: that is where the trouble is.
const screen = document.querySelector('.opening');
const title = screen.querySelector('.opening-title'), how = screen.querySelector('.opening-how'), kind = how.textContent;
let over = false, leaving = [];
const still = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
export const opening = {
  made(step) { if (!over) screen.dataset.made = String(step); },
  // Whose account, on which server: known once the page has read the list.
  name(server, account) {
    if (over) return;
    title.textContent = `Connecting to ${server}`;
    how.textContent = `as ${account} · ${kind}`;
  },
  // What the wait is for, in place of the words a long wait shows by itself.
  say(text) { if (!over) { screen.querySelector('.opening-long').textContent = text; screen.dataset.said = ''; } },
  ready() {
    if (over) return;
    over = true; screen.dataset.made = '4'; screen.dataset.state = 'ready';
    const gone = () => { if (screen.dataset.state === 'ready') screen.hidden = true; };
    if (still()) { gone(); return; }
    // Towards the server and out of sight, over a session already in use.
    leaving = [
      screen.querySelector('.opening-art').animate([{ transform: 'none' }, { transform: 'scale(1.14)' }], { duration: 220, easing: 'ease-in', fill: 'forwards' }),
      screen.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 220, easing: 'ease-in', fill: 'forwards' })
    ];
    leaving[1].finished.then(gone, gone);
  },
  // The session ended, or never started. place is where the drawing goes when
  // the page keeps what the session showed; asked is the person's own end,
  // which is no failure, however far the way had come; lost is a connection
  // that broke between this browser and Keybash; ours is a fault of Keybash's
  // own, found with the way already on: the way folds up, and our stop is red.
  ended({ place = null, asked = false, lost = false, ours = false } = {}) {
    const was = screen.dataset.state;
    if (!screen.isConnected || was === 'failed' || was === 'closed') return;
    over = true;
    if (ours) screen.dataset.made = '2';
    if (was !== 'ready' && !asked) {
      const parts = [...screen.querySelectorAll('.opening-stop, .opening-halo')], from = parts.map(part => getComputedStyle(part).strokeDashoffset);
      screen.dataset.state = 'failed';
      // From wherever the stop was to where it could not go on.
      if (!still()) parts.forEach((part, i) => part.animate([{ strokeDashoffset: from[i] }, { strokeDashoffset: getComputedStyle(part).strokeDashoffset }], { duration: 360, easing: 'cubic-bezier(0.5, 0, 0.3, 1)' }));
      return;
    }
    for (const animation of leaving) animation.cancel();
    if (place) place.prepend(screen);
    // Still lit for a moment, as it was in use; then it goes home. The
    // browser works out the lit drawing first, so there is a way back.
    if (!still()) screen.dataset.lit = '';
    if (lost) screen.dataset.lost = '';
    screen.dataset.state = 'closed'; screen.hidden = false;
    screen.getBoundingClientRect();
    setTimeout(() => { delete screen.dataset.lit; }, 250);
  },
  // The lab's own page starts from its sign-in code, with no way to draw.
  leave() { over = true; screen.remove(); }
};
