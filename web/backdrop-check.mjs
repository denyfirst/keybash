import assert from 'node:assert/strict';

// The drawing behind a page (.backdrop) is there to be seen and nothing else:
// the page is pictured with it and without it, and what differs is the
// drawing. It has to differ somewhere, but not behind any words; it takes no
// clicks and makes the page no larger; and the lit server is not left under
// the buttons beside a heading. `kind` is the drawing this page has: 'print',
// 'room' or none.
async function compare([withArt, without]) {
  const pixels = async text => {
    const picture = await createImageBitmap(new Blob([Uint8Array.from(atob(text), c => c.charCodeAt(0))], { type: 'image/png' }));
    const canvas = new OffscreenCanvas(picture.width, picture.height).getContext('2d'); canvas.drawImage(picture, 0, 0);
    return canvas.getImageData(0, 0, picture.width, picture.height);
  };
  const a = await pixels(withArt), b = await pixels(without), scale = a.width / innerWidth;
  const differs = (x, y) => { const o = (y * a.width + x) * 4; return Math.max(...[0, 1, 2].map(i => Math.abs(a.data[o + i] - b.data[o + i]))); };
  let drawn = 0, at = null;
  for (let y = 0; y < a.height; y += 2) for (let x = 0; x < a.width; x += 2) if (differs(x, y) > 8) { drawn++; at ??= [x / scale, y / scale]; }
  const behind = [], walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let text; (text = walk.nextNode());) {
    const el = text.parentElement; if (!text.data.trim() || !el.checkVisibility({ visibilityProperty: true })) continue;
    // Only what shows of it: a row that scrolls hides its end.
    const seen = [0, 0, innerWidth, innerHeight];
    for (let box = el; box && box !== document.body; box = box.parentElement) if (getComputedStyle(box).overflowX !== 'visible') { const r = box.getBoundingClientRect(); seen[0] = Math.max(seen[0], r.left); seen[1] = Math.max(seen[1], r.top); seen[2] = Math.min(seen[2], r.right); seen[3] = Math.min(seen[3], r.bottom); }
    const range = document.createRange(); range.selectNodeContents(text); let most = 0;
    for (const r of range.getClientRects()) for (let y = Math.ceil(Math.max(r.top, seen[1]) * scale); y < Math.min(r.bottom, seen[3]) * scale; y++) for (let x = Math.ceil(Math.max(r.left, seen[0]) * scale); x < Math.min(r.right, seen[2]) * scale; x++) most = Math.max(most, differs(x, y));
    if (most > 8) behind.push(`"${text.data.trim().slice(0, 40)}" (${most})`);
  }
  const hit = at && document.elementFromPoint(...at), lit = document.querySelector('.backdrop-room .rack-on')?.getBoundingClientRect();
  const covered = lit?.width ? [...document.querySelectorAll('.page-actions button')].filter(button => { const r = button.getBoundingClientRect(); return r.width && r.left < lit.right && r.right > lit.left && r.top < lit.bottom && r.bottom > lit.top; }).map(button => button.id) : [];
  return { drawn, behind, catches: !!hit?.closest('.backdrop'), covered };
}

export async function checkBackdrop(page, kind, where) {
  const shown = await page.locator('.backdrop').evaluateAll(all => all.filter(el => el.checkVisibility()).map(el => el.className));
  assert.deepEqual(shown, kind ? [`backdrop backdrop-${kind}`] : [], `${where}: the wrong drawing is behind the page`);
  if (!kind) return;
  // The page's policy lets no style in from outside, so the test asks the drawing itself.
  const show = on => page.locator(`.backdrop-${kind}`).evaluate((el, on) => { el.style.display = on ? '' : 'none'; return [document.documentElement.scrollWidth, document.documentElement.scrollHeight]; }, on);
  const picture = async () => (await page.screenshot({ animations: 'disabled' })).toString('base64');
  const size = await show(true), withArt = await picture(), bare = await show(false), without = await picture();
  await show(true); const found = await page.evaluate(compare, [withArt, without]);
  assert.deepEqual(size, bare, `${where}: the drawing makes the page larger`);
  assert(found.drawn > 2000, `${where}: the drawing does not show (${found.drawn} points)`);
  assert.deepEqual(found.behind, [], `${where}: the drawing is behind words`);
  assert(!found.catches, `${where}: the drawing takes clicks`);
  assert.deepEqual(found.covered, [], `${where}: a button covers the lit server`);
}
