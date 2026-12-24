// Whether the gateway is still there. A connection can end without a word: this
// computer leaves its network, a VPN goes down, a gate in between forgets it.
// The browser then keeps the socket open and says nothing, and a desktop just
// stands still. So the gateway sends a short word every five seconds
// (internal/terminalweb/pulse.go), and the page counts the silence:
//
// - after fifteen seconds it says that no answer comes. The connection may
//   come back by itself, and then the session goes on;
// - after a minute it is lost. The gateway ends its side after the same time.
//
// The gateway notices a browser that is gone by itself. The page sends nothing
// for that, and none of it counts as use of the session.
const alive = '{"type":"alive"}';
export const quietAfter = 15000;
export const lostAfter = 60000;
const lookEvery = 1000;

export const quietMessage = 'No answer from Keybash. The session goes on if it comes back soon.';
export const backMessage = 'The connection is back.';
export const lostMessage = 'The connection to Keybash was lost, so this session ended.';

// A socket that closed without the gateway's close: nothing said goodbye.
export const cutOff = event => event.code === 1006;

// quiet, back and lost are called as the silence starts, ends and has lasted
// too long; lost at most once, and nothing after it or after stop.
export function watchConnection({ quiet, back, lost, now = () => performance.now(), later = setTimeout, drop = clearTimeout }) {
  let heardAt = now(), due = heardAt + lookEvery, silent = false, over = false, timer = 0;
  const look = () => {
    if (over) return;
    const at = now(), late = at - due;
    due = at + lookEvery;
    timer = later(look, lookEvery);
    // A look that comes late says that the page stood still, not the network:
    // a tab put to sleep, or a computer. What arrived meanwhile is handed over
    // first, and the next look judges.
    if (late > lookEvery) return;
    const silence = at - heardAt;
    if (silence >= lostAfter) { stop(); lost(); } else if (silence >= quietAfter && !silent) { silent = true; quiet(); }
  };
  function stop() { over = true; drop(timer); }
  timer = later(look, lookEvery);
  return {
    stop,
    // Every message counts. True for the gateway's own word, which is for
    // nobody else on the page.
    heard(data) {
      if (!over) { heardAt = now(); if (silent) { silent = false; back(); } }
      return data === alive;
    }
  };
}
