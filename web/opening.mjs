// The opening screen: from a session page's first paint until its session is
// there, the wordmark's stop leaves the word and goes to the server. It is in
// the page's own markup, so it shows before any script has come, however slow
// the network. The way lights as far as the page really is (data-made):
//   1  the page itself is loading;
//   2  the scripts are here, and Keybash is asked to open the session;
//   3  Keybash took it, and is reaching the server;
//   4  the server let the account in, and its first picture is awaited.
// It holds nothing back: it takes no clicks or keys, the session under it is
// live at once, and it leaves the moment there is something to see. When the
// session never starts, the stop rests where the way broke, over the reason.
const screen = document.querySelector('.opening');
const title = screen.querySelector('.opening-title'), how = screen.querySelector('.opening-how'), kind = how.textContent;
let over = false;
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
    const gone = () => { screen.hidden = true; };
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { gone(); return; }
    // Towards the server and out of sight, over a session already in use.
    screen.querySelector('.opening-art').animate([{ transform: 'none' }, { transform: 'scale(1.14)' }], { duration: 220, easing: 'ease-in', fill: 'forwards' });
    screen.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 220, easing: 'ease-in', fill: 'forwards' }).finished.then(gone, gone);
  },
  failed() { if (!over) { over = true; screen.dataset.state = 'failed'; } },
  // The lab's own page starts from its sign-in code, with no way to draw.
  leave() { over = true; screen.remove(); }
};
