import assert from 'node:assert/strict';

// The session bar keeps one line at every width (sessionChrome in remote.mjs):
// none of its parts overlaps another or leaves the bar, the connection's name
// keeps a few letters wider than a phone, and a wide bar shows everything
// again. `longer` is a status word the page really uses, with the classes it
// has then (once connected the word is written out only while waiting). It
// is set without a resize, so the bar has to fit again when its words change.
// The clock of an account with an end (ADR 0016) shows throughout with its
// longest words, once past the hour and once within it: from a phone's width
// up it keeps at least its face, and within the hour its minutes.
const room = 80, clocks = [
  { phase: 'until', words: 'Until Wed 30 Dec 2026', short: '30 Dec 2026' },
  { phase: 'soon', words: 'Ends in 60 min', short: '60 min' },
];

// Runs in the page. With no widths it checks the bar as the window is; with
// widths it narrows the session to each in turn, so the steps run quickly.
async function inPage({ widths, longer, longerClass, room, shown }) {
  const session = document.querySelector('.session'), bar = session.querySelector('.bar'), clock = bar.querySelector('.session-ends');
  // Shown again before each width: on a page whose account has no end, the
  // page's own next read hides it.
  const force = () => { if (clock) { clock.hidden = false; clock.dataset.phase = shown.phase; clock.querySelector('.session-ends-text').textContent = shown.words; clock.querySelector('.session-ends-short').textContent = shown.short; } };
  const status = document.getElementById('status'), name = bar.querySelector('.session-name'), before = status.textContent;
  let missed = 0;
  // The page's own observers were made first, so they have run when these answer.
  const resized = () => new Promise(done => { const seen = new ResizeObserver(() => { seen.disconnect(); setTimeout(done); }); seen.observe(session); });
  const settled = () => new Promise(done => setTimeout(done));
  const problems = [];
  const measure = said => {
    const outer = bar.getBoundingClientRect(), label = `${Math.round(outer.width)} px${said}, ${shown.phase}`;
    const parts = [...bar.querySelectorAll('.session-mark, #status, .session-name, .session-kind, .session-ends, .session-recorded, .tools > *')]
      .map(el => ({ part: el.id || el.className, box: el.getBoundingClientRect() }))
      .filter(({ box }) => box.width > 1); // a word kept only for screen readers is 1 px
    for (const { part, box } of parts) if (box.left < outer.left - 0.5 || box.right > outer.right + 0.5) problems.push(`${label}: ${part} leaves the bar`);
    // Its framed parts stand on whole pixels, and a chip's word is trimmed to
    // its 8px capitals and centred: at 100% half a pixel drew a word and its
    // light apart, and a blurred frame around them.
    for (const el of bar.querySelectorAll('.session-kind, .session-ends, .session-recorded, .tools > :not(.size)')) {
      const box = el.getBoundingClientRect();
      if (box.width > 1 && ((box.top - outer.top) % 1 || box.height % 1)) problems.push(`${label}: ${el.id || el.className} is off whole pixels`);
    }
    for (const word of bar.querySelectorAll('.kind-word, .rec-word, .session-ends-text, .session-ends-short')) {
      const box = word.getBoundingClientRect(), chip = word.parentElement.getBoundingClientRect();
      if (box.width <= 1) continue;
      if (Math.abs(box.height - 8) > 0.02 || Math.abs((box.top - chip.top) - (chip.bottom - box.bottom)) > 0.02) problems.push(`${label}: ${word.className} is not its capitals, centred`);
    }
    // The other words are trimmed to their capitals too, 10px in the page's own
    // typeface, and stand in the middle of the bar.
    for (const word of bar.querySelectorAll('#status, .session-name, .size, .label, .zoom-reset > span')) {
      const box = word.getBoundingClientRect(), style = getComputedStyle(word);
      if (box.width <= 1) continue;
      const own = box.height - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
      const trimmed = word.matches('.session-name, .label') ? Math.abs(own - 10) <= 0.02 : own < parseFloat(style.fontSize) * 0.85;
      if (!trimmed || Math.abs(box.top + box.height / 2 - outer.top - bar.clientHeight / 2) > 0.02) problems.push(`${label}: ${word.id || word.className || word.parentElement.id} is not its capitals, in the middle`);
    }
    for (let i = 0; i < parts.length; i++) for (let j = i + 1; j < parts.length; j++) {
      const a = parts[i].box, b = parts[j].box;
      if (a.left < b.right - 0.5 && b.left < a.right - 0.5) problems.push(`${label}: ${parts[i].part} overlaps ${parts[j].part}`);
    }
    // A clock the page itself hid (its account's end was read again) is not the bar's doing.
    if (clock && clock.hidden) missed++;
    else if (clock && outer.width >= 360) {
      const seen = selector => clock.querySelector(selector).getBoundingClientRect().width > 1;
      if (bar.classList.contains('fit-10')) problems.push(`${label}: the clock stepped out`);
      else if (shown.phase === 'soon' && outer.width >= 400 && !seen('.session-ends-text') && !seen('.session-ends-short')) problems.push(`${label}: the minutes went`);
    }
    // A clock that stepped out takes nothing with it: the name is back.
    if (bar.classList.contains('fit-10') && name.textContent && getComputedStyle(name).display === 'none') problems.push(`${label}: the name went with the clock`);
    // A name that gave way to the clock has no room either.
    if (outer.width > 760 && (name.clientWidth < Math.min(name.scrollWidth, room) || (name.textContent && getComputedStyle(name).display === 'none'))) problems.push(`${label}: the name has no room`);
  };
  const check = async () => {
    force(); await resized(); measure('');
    if (!longer) return;
    const classes = status.className;
    force(); status.className = longerClass; status.textContent = longer; await settled(); measure(` saying "${longer}"`);
    status.className = classes; status.textContent = before; await settled();
  };
  if (!widths) await check();
  else {
    for (const width of widths) { session.style.width = `${width}px`; await check(); }
    session.style.removeProperty('width'); force(); await resized(); measure('');
  }
  // At most one read lands while a sweep runs (one every 30 seconds).
  if (missed > 2) problems.push(`the clock was hidden at ${missed} widths`);
  return { problems, steps: [...bar.classList].filter(c => c.startsWith('fit-')).length };
}

export async function checkBarFits(page, what, longer, longerClass = '') {
  const { width: was, height } = page.viewportSize(), problems = [];
  for (const shown of clocks) {
    // Up to a phone's width the window itself narrows: the page's phone rules follow it.
    for (const width of [320, 360, 400, 480, 560, 640, 700, 760]) {
      await page.setViewportSize({ width, height });
      problems.push(...(await page.evaluate(inPage, { widths: null, longer, longerClass, room, shown })).problems);
    }
    // Wider, the session narrows 10 px at a time inside the page, then widens again.
    await page.setViewportSize({ width: 1600, height });
    const narrower = []; for (let width = 1600; width >= 770; width -= 10) narrower.push(width);
    problems.push(...(await page.evaluate(inPage, { widths: narrower, longer, longerClass, room, shown })).problems);
    const back = await page.evaluate(inPage, { widths: narrower.filter(width => width % 40 === 0).reverse(), longer: null, room, shown });
    problems.push(...back.problems);
    assert.equal(back.steps, 0, `${what} bar, ${shown.phase}: a wide window does not show everything again`);
  }
  assert.deepEqual(problems, [], `${what} bar`);
  await page.setViewportSize({ width: was, height });
}
