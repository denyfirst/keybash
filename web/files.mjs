// The Files page: one folder of a server at a time. Everything it knows about
// the server arrives through files-socket.mjs; nothing here reaches the server
// another way. Remote names are untrusted: they are written as text, never as
// markup, and a character that draws nothing, or turns the text after it, is
// shown as a visible mark (unseen.mjs).

import { openFiles, unchanged } from './files-socket.mjs';
import { systems } from './systems.mjs';
import { dateText, followEnd } from './session-ends.mjs';
import { notStarted } from './remote.mjs';
import { opening } from './opening.mjs';
import { quietMessage, backMessage } from './connection.mjs';
import { hasUnseen, inWords, replaceUnseen, withMarks } from './unseen.mjs';

const $ = id => document.getElementById(id);
const MAX_NAME = 255;
const MAX_FILE = 2 * 1024 ** 3;

const state = {
  session: null,
  home: null, // the account's home folder, from the first listing
  path: '/',
  entries: [],
  sort: { key: 'name', down: false },
  filter: '',
  selected: new Set(),
  active: 0,
  busy: false,
  stale: false, // the folder changed while a listing was on its way
  changes: 0, // changes the server has not answered yet
  leaving: false, // Disconnect was pressed: nothing new starts
};
const over = () => state.leaving || document.body.dataset.stage === 'ended';

// ── Names, shown for what they are ─────────────────────────────────────────
const nameNodes = name => withMarks(name, 'A hidden character in this name');
// A name on a row, where there may be no room for all of it: its middle is cut
// (files.css), for its end says what kind of file it is. The end is as many
// characters as ten digits have room for. A name written from right to left
// stays in one piece, since two would change places.
const rightToLeft = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;
const room = char => hasUnseen(char) ? 7 : /\p{M}/u.test(char) ? 0 : /[A-Zmw@%&]|[^\0-\u10ff]/u.test(char) ? 1.7 : 1;
function rowName(name) {
  const chars = [...name];
  let at = chars.length, left = 10;
  while (at > 0 && (left -= room(chars[at - 1])) >= 0) at--;
  while (at > 0 && at < chars.length && /\p{M}/u.test(chars[at])) at--;
  if (at < 8 || rightToLeft.test(name)) return nameNodes(name);
  const out = document.createDocumentFragment();
  for (const [part, text] of [['name-start', chars.slice(0, at)], ['name-end', chars.slice(at)]]) {
    const span = document.createElement('span');
    span.className = part; span.append(nameNodes(text.join(''))); out.append(span);
  }
  return out;
}
// The name a download is saved under: the same, with hidden characters and
// separators replaced, so it cannot pretend to be another kind of file.
function saveName(name) {
  return replaceUnseen(name, '_').replace(/[/\\]/g, '_').replace(/^\.+/, '_') || 'download';
}
function nameProblem(name, taken) {
  if (!name.trim()) return 'Type a name.';
  if (name === '.' || name === '..') return 'That name is reserved.';
  if (name.includes('/')) return 'A name cannot hold a slash.';
  if (hasUnseen(name)) return `A name cannot hold hidden characters: ${inWords(name)}`;
  if (new TextEncoder().encode(name).length > MAX_NAME) return `A name is at most ${MAX_NAME} bytes.`;
  if (taken.has(name)) return 'Something in this folder already has that name.';
  return '';
}

// ── Paths ──────────────────────────────────────────────────────────────────
const join = (dir, name) => (dir === '/' ? `/${name}` : `${dir}/${name}`);
const parent = path => (path === '/' ? '/' : path.slice(0, path.lastIndexOf('/')) || '/');
const base = path => path.slice(path.lastIndexOf('/') + 1);
// An entry keeps the folder it was listed in and its whole path. What a person
// chose there is what a change or a transfer reaches, whatever folder the page
// shows by then: nothing below puts a path together from the folder open now.
const placed = (dir, entry) => ({ ...entry, dir, path: entry.readable ? join(dir, entry.name) : '' });

// ── Numbers people read ────────────────────────────────────────────────────
function bytes(size) {
  if (size < 1024) return `${size} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}
const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
function when(seconds) {
  if (!seconds) return '—';
  const date = new Date(seconds * 1000);
  const today = new Date();
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  if (date.toDateString() === today.toDateString()) return `Today, ${clock.format(date)}`;
  if (date.toDateString() === yesterday.toDateString()) return `Yesterday, ${clock.format(date)}`;
  return `${dateText(date, true)}, ${clock.format(date)}`;
}

// ── What a row is ──────────────────────────────────────────────────────────
const isFolder = entry => entry.kind === 'dir' || (entry.kind === 'link' && entry.target === 'dir');
const isFile = entry => entry.kind === 'file' || (entry.kind === 'link' && entry.target === 'file');
const kinds = [
  ['archive', /\.(zip|tar|gz|tgz|xz|bz2|zst|7z|rar|deb|rpm)$/i],
  ['image', /\.(png|jpe?g|gif|webp|svg|bmp|ico|tiff?)$/i],
  ['code', /\.(sh|bash|py|go|rs|js|mjs|ts|c|h|cpp|java|rb|php|pl|ps1|sql|json|ya?ml|toml|xml|html?|css)$/i],
  ['text', /\.(txt|md|log|conf|cfg|ini|env|csv|pem|pub|crt|service)$/i],
];
function glyph(entry) {
  let name = 'other';
  if (entry.kind === 'dir') name = 'folder';
  else if (entry.kind === 'link') name = entry.target === 'dir' ? 'folder' : 'link';
  else if (entry.kind === 'file') name = kinds.find(([, test]) => test.test(entry.name))?.[0] ?? 'file';
  return icon(name);
}
// Icons are drawn once, in the page's templates, and only ever copied.
function icon(name) { return $(`glyph-${name}`).content.firstElementChild.cloneNode(true); }

// ── Painting the folder ────────────────────────────────────────────────────
function visible() {
  const filter = state.filter.toLowerCase();
  const rows = state.entries.filter(entry => !filter || (entry.readable && entry.name.toLowerCase().includes(filter)));
  const { key, down } = state.sort;
  const byName = (a, b) => a.name.localeCompare(b.name, 'en', { numeric: true, sensitivity: 'base' });
  const by = { name: byName, size: (a, b) => (a.size ?? 0) - (b.size ?? 0), time: (a, b) => (a.time ?? 0) - (b.time ?? 0) }[key];
  return rows.sort((a, b) => (isFolder(b) - isFolder(a)) || (down ? -by(a, b) : by(a, b)) || byName(a, b));
}

function paintCrumbs() {
  const nav = $('crumbs');
  nav.replaceChildren();
  const home = state.home ?? '/';
  const inHome = state.path === home || state.path.startsWith(`${home}/`);
  const parts = [];
  if (inHome) {
    parts.push({ label: 'home', path: home, home: true });
    for (const piece of state.path.slice(home.length).split('/').filter(Boolean)) parts.push({ label: piece, path: join(parts.at(-1).path, piece) });
  } else {
    parts.push({ label: '/', path: '/', root: true });
    for (const piece of state.path.split('/').filter(Boolean)) parts.push({ label: piece, path: join(parts.at(-1).path, piece) });
  }
  parts.forEach((part, index) => {
    if (index > 0 && !parts[index - 1].root) { const sep = document.createElement('span'); sep.className = 'crumb-sep'; sep.textContent = '/'; sep.setAttribute('aria-hidden', 'true'); nav.append(sep); }
    const last = index === parts.length - 1;
    const node = document.createElement(last ? 'span' : 'button');
    if (last) { node.className = 'crumb-here'; node.setAttribute('aria-current', 'location'); } else { node.type = 'button'; node.addEventListener('click', () => go(part.path)); }
    if (part.home) {
      node.classList.add('crumb-home');
      node.setAttribute('aria-label', `Home folder, ${inWords(home)}`);
      node.title = inWords(home);
      node.append(icon('home'), 'Home');
    } else node.append(nameNodes(part.label));
    nav.append(node);
  });
  const edit = document.createElement('button');
  edit.type = 'button';
  edit.className = 'ghost icon-button crumb-edit';
  edit.title = 'Go to a folder by its path';
  edit.setAttribute('aria-label', 'Go to a folder by its path');
  edit.append(icon('edit'));
  edit.addEventListener('click', editPath);
  nav.append(edit);
}

function editPath() {
  const nav = $('crumbs');
  const field = document.createElement('input');
  field.value = state.path;
  field.spellcheck = false;
  field.autocomplete = 'off';
  field.maxLength = 4096;
  field.setAttribute('aria-label', 'Folder path');
  nav.replaceChildren(field);
  field.focus();
  field.select();
  let done = false;
  const finish = target => { if (done) return; done = true; if (target) go(target); else paintCrumbs(); };
  field.addEventListener('keydown', event => {
    if (event.key === 'Enter') { event.preventDefault(); const typed = field.value.trim(); finish(typed.startsWith('/') ? typed.replace(/\/+$/, '') || '/' : join(state.path, typed)); }
    if (event.key === 'Escape') { event.preventDefault(); finish(null); }
  });
  field.addEventListener('blur', () => finish(null));
}

function row(entry, index) {
  const tr = document.createElement('tr');
  tr.tabIndex = index === state.active ? 0 : -1;
  tr.dataset.index = String(index);
  const picked = state.selected.has(entry.name);
  tr.setAttribute('aria-selected', String(picked));

  const pick = document.createElement('td');
  pick.className = 'col-pick';
  const box = document.createElement('input');
  box.type = 'checkbox';
  box.checked = picked;
  box.disabled = !entry.readable;
  box.setAttribute('aria-label', entry.readable ? `Select ${inWords(entry.name)}` : 'Select');
  box.addEventListener('change', () => { toggle(entry, box.checked); });
  pick.append(box);

  const name = document.createElement('td');
  name.className = 'col-name';
  const cell = document.createElement('div');
  cell.className = 'name-cell';
  cell.append(glyph(entry));
  const text = document.createElement('div');
  text.className = 'name-text';
  let line;
  if (!entry.readable) {
    line = document.createElement('span');
    line.className = 'name-line name-unreadable';
    line.textContent = 'A name that is not readable text';
    line.title = 'Keybash shows only names in UTF-8 and offers no action on this one.';
  } else if (isFolder(entry)) {
    // A folder's name reads as a link: it never lifts like the page's button.
    line = document.createElement('button');
    line.type = 'button';
    line.className = 'name-open link-button';
    line.tabIndex = -1;
    line.append(rowName(entry.name));
    line.addEventListener('click', () => go(entry.path));
  } else {
    line = document.createElement('span');
    line.className = 'name-line';
    line.append(rowName(entry.name));
  }
  if (entry.readable) line.title = inWords(entry.name);
  if (entry.kind === 'link') {
    const mark = document.createElement('span');
    mark.className = 'link-mark';
    mark.textContent = 'link';
    mark.title = entry.target === 'dir' ? 'A link to a folder' : entry.target === 'file' ? 'A link to a file' : 'A link';
    line.append(mark);
  }
  const meta = document.createElement('span');
  meta.className = 'name-meta';
  meta.textContent = isFolder(entry) ? when(entry.time) : `${bytes(entry.size ?? 0)} · ${when(entry.time)}`;
  text.append(line, meta);
  cell.append(text);
  name.append(cell);

  const size = document.createElement('td');
  size.className = 'col-size';
  size.textContent = isFile(entry) ? bytes(entry.size ?? 0) : '—';
  const time = document.createElement('td');
  time.className = 'col-time';
  time.textContent = when(entry.time);

  const acts = document.createElement('td');
  acts.className = 'col-acts';
  const box2 = document.createElement('div');
  box2.className = 'row-acts';
  if (entry.readable) {
    box2.append($('row-actions').content.cloneNode(true));
    const download = box2.querySelector('.act-download');
    if (isFile(entry)) download.addEventListener('click', () => downloadAll([entry]));
    else download.remove();
    box2.querySelector('.act-rename').addEventListener('click', () => rename(entry));
    box2.querySelector('.act-delete').addEventListener('click', () => remove([entry]));
    for (const button of box2.querySelectorAll('button')) { button.tabIndex = -1; button.title = button.getAttribute('aria-label'); }
  }
  acts.append(box2);

  tr.append(pick, name, size, time, acts);
  tr.addEventListener('click', event => {
    if (event.target.closest('button, input')) return;
    state.active = index;
    if (event.ctrlKey || event.metaKey) toggle(entry, !state.selected.has(entry.name));
    else focusRow(index);
  });
  tr.addEventListener('dblclick', event => { if (!event.target.closest('button, input')) openEntry(entry); });
  tr.addEventListener('focus', () => { state.active = index; });
  return tr;
}

function paint() {
  const rows = visible();
  state.active = Math.min(state.active, Math.max(rows.length - 1, 0));
  $('rows').replaceChildren(...rows.map(row));
  const empty = rows.length === 0;
  $('empty').hidden = !empty;
  $('empty-title').textContent = state.entries.length ? 'Nothing here matches the filter' : 'This folder is empty';
  $('empty-hint').textContent = state.entries.length ? 'Clear the filter to see everything.' : (state.session?.mode === 'both' ? 'Drop files here, or press Upload.' : 'There is nothing to download here.');
  for (const th of document.querySelectorAll('th[aria-sort]')) {
    const key = th.querySelector('.sort').dataset.sort;
    th.setAttribute('aria-sort', key === state.sort.key ? (state.sort.down ? 'descending' : 'ascending') : 'none');
  }
  const folders = state.entries.filter(isFolder).length;
  const files = state.entries.filter(isFile);
  const total = files.reduce((sum, entry) => sum + (entry.size ?? 0), 0);
  $('files-summary').textContent = state.entries.length
    ? [folders && `${folders} folder${folders === 1 ? '' : 's'}`, files.length && `${files.length} file${files.length === 1 ? '' : 's'}`, files.length && bytes(total)].filter(Boolean).join(' · ')
    : '';
  paintSelection();
}

function paintSelection() {
  const count = state.selected.size;
  $('selection').hidden = count === 0;
  $('selection-count').textContent = String(count);
  const all = $('pick-all');
  const readable = state.entries.filter(entry => entry.readable).length;
  all.checked = readable > 0 && count === readable;
  all.indeterminate = count > 0 && count < readable;
  const rows = visible();
  for (const tr of $('rows').children) {
    const entry = rows[Number(tr.dataset.index)];
    const picked = state.selected.has(entry?.name);
    tr.setAttribute('aria-selected', String(picked));
    const box = tr.querySelector('input[type=checkbox]');
    if (box) box.checked = picked;
  }
}

function toggle(entry, on) {
  if (!entry.readable) return;
  if (on) state.selected.add(entry.name); else state.selected.delete(entry.name);
  paintSelection();
}

function focusRow(index) {
  const rows = $('rows').children;
  if (!rows.length) return;
  state.active = Math.max(0, Math.min(index, rows.length - 1));
  for (const tr of rows) tr.tabIndex = -1;
  rows[state.active].tabIndex = 0;
  rows[state.active].focus();
}

// ── Messages ───────────────────────────────────────────────────────────────
const reasons = {
  exists: 'Something with that name is already there.',
  missing: 'It is no longer there.',
  denied: 'The server account may not do that here.',
  'not-empty': 'The folder is not empty. Delete what is inside it first.',
  'too-large': 'Files of up to 2 GB can be moved here.',
  'not-allowed': 'This server does not allow that.',
  failed: 'The server could not do that.',
  'not-kept': 'Nothing was replaced: the server would not give the new file the permissions of the one there.',
  'in-part': 'The server did only a part of it. Look in this folder for a name that begins with .keybash- before you try again.',
  ended: 'The session ended before the server answered.',
  'ended-replacing': 'The session ended before the server answered. If the file is missing now, look in this folder for a name that begins with .keybash-.',
  unsent: 'Not started: the session ended.',
  unreadable: 'The file on this computer changed or cannot be read. Choose it again.',
  short: 'The file ended early, so nothing was saved. Download it again.',
};
// The line under the toolbar: what the last operation did, or the latest word
// on when access ends (ADR 0016). Moving around, or an operation with nothing
// to say, leaves such a word in place; any other word replaces it. A list
// holds a name's own marks between its words.
function say(text, ends = false) {
  const line = $('message');
  if (!text && !ends && 'ends' in line.dataset) return;
  line.replaceChildren(...(Array.isArray(text) ? text : [text]));
  line.hidden = !text;
  if (ends && text) line.dataset.ends = ''; else delete line.dataset.ends;
}
const reasonText = error => reasons[error?.reason] ?? reasons.failed;
const sayWhy = (name, error) => say([nameNodes(name), `: ${reasonText(error)}`]);

// ── Moving around ──────────────────────────────────────────────────────────
async function go(path, keep = false) {
  if (state.busy) { if (keep && path === state.path) state.stale = true; return; }
  const from = state.path;
  state.busy = true;
  document.body.dataset.busy = '';
  try {
    const listing = await state.session.list(path);
    if (state.home === null) {
      // Until a folder is known there is none to put anything in.
      state.home = listing.path;
      for (const id of ['new-folder', 'upload']) $(id).disabled = false;
    }
    const same = listing.path === state.path;
    state.path = listing.path;
    state.entries = listing.entries.map(entry => placed(listing.path, entry));
    if (!same || !keep) { state.selected.clear(); state.active = 0; }
    else for (const name of [...state.selected]) if (!listing.entries.some(entry => entry.name === name)) state.selected.delete(name);
    if (!same) { state.filter = ''; $('filter').value = ''; say(''); }
    $('drop-path').replaceChildren(nameNodes(state.path));
    paintTitle();
    paintCrumbs();
    paint();
  } catch (error) {
    if (over()) return;
    say(error?.reason === 'missing' ? 'That folder is not there.' : error?.reason === 'too-large' ? 'That folder holds more than 10,000 names, more than this page lists.' : reasonText(error));
    paintCrumbs();
  } finally {
    state.busy = false;
    delete document.body.dataset.busy;
    if (state.stale) { state.stale = false; if (state.path === from && !over()) refresh(); }
  }
}
// Until the first folder is there, that is the account's home.
const refresh = () => go(state.home === null ? '' : state.path, true);
// A folder that changed is read again when it is the one open.
const changed = dir => { if (state.path === dir && !over()) return refresh(); };

function openEntry(entry) {
  if (!entry.readable) return;
  if (isFolder(entry)) go(entry.path);
  else if (isFile(entry)) downloadAll([entry]);
}

// ── Transfers ──────────────────────────────────────────────────────────────
// The tray holds everything that takes a while: each file on its way up or
// down, and a delete of several things. A line is there from the moment it was
// asked for until it is cleared, and always says how it ended.
const tray = { items: [] };
const ways = {
  up: 'M12 19V5M6.5 10.5 12 5l5.5 5.5',
  down: 'M12 5v14M6.5 13.5 12 19l5.5-5.5',
  delete: 'M4.5 7h15M10 11v6M14 11v6M6.5 7l1 12a1.5 1.5 0 0 0 1.5 1.4h6a1.5 1.5 0 0 0 1.5-1.4l1-12M9.5 7V4.5h5V7',
};
const unfinished = item => item.li.dataset.state === 'waiting' || item.li.dataset.state === 'running';
function transferItem(kind, name, total, path) {
  const li = document.createElement('li');
  li.className = 'transfer';
  li.dataset.kind = kind;
  li.dataset.state = 'waiting';
  const way = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  way.setAttribute('viewBox', '0 0 24 24');
  way.setAttribute('class', 'row-glyph');
  way.setAttribute('aria-hidden', 'true');
  const arrow = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  arrow.setAttribute('d', ways[kind]);
  way.append(arrow);
  const label = document.createElement('p');
  label.className = 'transfer-name';
  label.append(rowName(name));
  label.title = inWords(path);
  const detail = document.createElement('p');
  detail.className = 'transfer-detail';
  detail.textContent = 'Waiting';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ghost icon-button';
  cancel.setAttribute('aria-label', kind === 'delete' ? 'Stop deleting' : `Cancel ${inWords(name)}`);
  cancel.title = kind === 'delete' ? 'Stop' : 'Cancel';
  cancel.append(icon('cancel'));
  const bar = document.createElement('progress');
  bar.max = Math.max(total, 1);
  bar.value = 0;
  li.append(way, label, cancel, detail, bar);
  const item = { li, detail, bar, cancel, total, started: 0, controller: new AbortController(), kind };
  cancel.addEventListener('click', () => item.controller.abort());
  // One whose turn has not come ends at once; a running one when the server
  // has let go of it.
  item.controller.signal.addEventListener('abort', () => { if (li.dataset.state === 'waiting') finish(item, 'cancelled', 'Cancelled'); }, { once: true });
  place(li);
  tray.items.push(item);
  paintTray();
  return item;
}
// What moves is on top, then what waits in its order, then what has ended.
function place(li) {
  const list = $('transfer-list');
  list.insertBefore(li, [...list.children].find(other => other !== li && !['waiting', 'running'].includes(other.dataset.state)) ?? null);
}
function begin(item) {
  if (item.li.dataset.state !== 'waiting') return;
  item.li.dataset.state = 'running';
  item.started = performance.now();
  item.detail.textContent = '';
  if ($('transfer-list').firstElementChild !== item.li) $('transfer-list').prepend(item.li);
}
function progress(item, done) {
  item.bar.value = done;
  const seconds = (performance.now() - item.started) / 1000;
  const speed = seconds > 0.3 ? done / seconds : 0;
  const left = speed > 0 ? Math.ceil((item.total - done) / speed) : 0;
  item.detail.textContent = `${bytes(done)} of ${bytes(item.total)}${speed ? ` · ${bytes(speed)}/s` : ''}${left > 1 ? ` · ${left < 60 ? `${left} s` : `${Math.ceil(left / 60)} min`} left` : ''}`;
}
// How a line ended: done, kept (the server's own file stays), cancelled by
// the person, or failed. The first ending stands.
function finish(item, outcome, text) {
  if (!unfinished(item)) return;
  item.li.dataset.state = outcome;
  if (outcome === 'done') item.bar.value = item.bar.max;
  item.detail.textContent = text;
  item.cancel.hidden = true;
  place(item.li);
  paintTray();
}
// What a replace may have left on the server counts for more than a Cancel that
// came too late to stop it.
function failure(item, error) {
  const why = error?.reason;
  if (why === 'in-part') finish(item, 'failed', reasons[why]);
  else if (why === 'ended' && item.replaces) finish(item, 'failed', reasons['ended-replacing']);
  else if (item.controller.signal.aborted) finish(item, 'cancelled', 'Cancelled');
  else finish(item, 'failed', reasonText(error));
}
function paintTray() {
  const left = tray.items.filter(unfinished), failed = tray.items.filter(item => item.li.dataset.state === 'failed').length;
  $('transfers').hidden = tray.items.length === 0;
  $('transfers-title').textContent = left.length > 1 ? `${left.length} left to do`
    : left.length ? (left[0].kind === 'delete' ? 'Deleting' : '1 transfer in progress')
      : failed ? `Finished, ${failed} failed` : 'Transfers finished';
  $('transfers-clear').hidden = left.length > 0;
}

async function downloadAll(entries) {
  const files = entries.filter(isFile);
  if (files.length < entries.length) say('Folders are not downloaded. Open one to download what is inside it.');
  const items = files.map(entry => [entry, transferItem('down', entry.name, entry.size ?? 0, entry.path)]);
  for (const [entry, item] of items) {
    if (!unfinished(item)) continue;
    if (over()) { finish(item, 'failed', reasons.unsent); continue; }
    if ((entry.size ?? 0) > MAX_FILE) { finish(item, 'failed', reasons['too-large']); continue; }
    try {
      const blob = await state.session.download(entry.path, { signal: item.controller.signal, started: () => begin(item), progress: done => progress(item, done) });
      const url = URL.createObjectURL(new Blob([blob], { type: 'application/octet-stream' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = saveName(entry.name);
      link.rel = 'noopener';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      finish(item, 'done', `Downloaded · ${bytes(blob.size)}`);
    } catch (error) {
      failure(item, error);
      if (error?.reason === 'missing') changed(entry.dir);
    }
  }
}

// One question at a time. A sheet that is wanted while another is open waits
// until that one is answered, so an answer never counts for a question that
// was not on the screen. prepare writes the sheet just before it shows.
let asked = Promise.resolve();
function ask(dialog, prepare, shown) {
  const answer = asked.then(() => {
    if (over()) return '';
    prepare();
    return new Promise(resolve => {
      dialog.addEventListener('close', () => resolve(dialog.returnValue), { once: true });
      dialog.returnValue = '';
      dialog.showModal();
      shown?.();
    });
  });
  asked = answer.then(() => {}, () => {});
  return answer;
}

// Uploads go one after another, each into the folder that was open when its
// files were chosen.
let uploads = Promise.resolve();
function uploadAll(list) {
  if (state.session?.mode !== 'both' || state.home === null || over()) return;
  const dir = state.path, there = new Map(state.entries.map(entry => [entry.name, entry]));
  const items = list.map(file => ({ file, item: transferItem('up', file.name, file.size, join(dir, file.name)) }));
  uploads = uploads.then(async () => {
    const batch = { dir, there, items, every: null };
    for (const { file, item } of items) {
      if (!unfinished(item)) continue;
      try { await upload(batch, file, item); } catch (error) { failure(item, error); }
    }
    const failed = items.filter(({ item }) => item.li.dataset.state === 'failed').length;
    if (failed && !over()) say(`${items.length === 1 ? 'The file was' : `${failed} of ${items.length} files`} not uploaded. Transfers says why.`);
  });
}
async function upload(batch, file, item) {
  if (over()) { finish(item, 'failed', reasons.unsent); return; }
  const problem = nameProblem(file.name, new Set());
  if (problem) { finish(item, 'failed', problem); return; }
  if (file.size > MAX_FILE) { finish(item, 'failed', reasons['too-large']); return; }
  // A file that changed or went away while it waited is found out here,
  // before the server is asked for anything.
  try { await unchanged(file); } catch { finish(item, 'failed', reasons.unreadable); return; }
  const path = join(batch.dir, file.name), known = batch.there.get(file.name);
  if (known && !isFile(known)) { finish(item, 'failed', known.kind === 'other' ? reasons.exists : 'A folder there already has that name.'); return; }
  let replace = false;
  for (;;) {
    if (replace || known) {
      if (!await mayReplace(batch, file.name, item)) return;
      replace = item.replaces = true;
    }
    try {
      await state.session.upload(path, file, { replace, signal: item.controller.signal, started: () => begin(item), progress: done => progress(item, done) });
      break;
    } catch (error) {
      // The server knows better than a list read earlier: a name that came
      // there since asks too. After any other word the list is read again, as
      // it may no longer be true.
      if (replace || error?.reason !== 'exists') { changed(batch.dir); throw error; }
      replace = true;
    }
  }
  finish(item, 'done', `Uploaded · ${bytes(file.size)}`);
  changed(batch.dir);
}
// Whether the file there may be replaced; a no, or the end of the session,
// is written on the line.
async function mayReplace(batch, name, item) {
  let answer = batch.every;
  if (answer === null) {
    item.detail.textContent = 'Waiting for your answer';
    answer = await ask($('replace-dialog'), () => {
      $('replace-title').replaceChildren('Replace ', nameNodes(name), '?');
      $('replace-where').replaceChildren(nameNodes(batch.dir));
      $('replace-all').checked = false;
      $('replace-all').parentElement.hidden = batch.items.filter(other => unfinished(other.item)).length < 2;
    });
    if (answer && $('replace-all').checked) batch.every = answer;
  }
  if (over()) { finish(item, 'failed', reasons.unsent); return false; }
  if (answer !== 'replace') { finish(item, 'kept', 'Not uploaded: the file there was kept.'); return false; }
  return true;
}

// ── Changing things ────────────────────────────────────────────────────────
// Each change takes its folder when its button is pressed, and its sheet says
// which one it is.
async function change(work) {
  state.changes += 1;
  try { return await work(); } finally { state.changes -= 1; }
}
async function nameDialog({ title, dir, action, start = '' }) {
  const field = $('name-input');
  const taken = new Set(state.entries.map(entry => entry.name));
  taken.delete(start);
  const check = event => {
    const problem = nameProblem(field.value, taken);
    if (problem) { event.preventDefault(); $('name-hint').textContent = problem; field.focus(); }
  };
  $('name-form').addEventListener('submit', check);
  const answer = await ask($('name-dialog'), () => {
    $('name-title').textContent = title;
    $('name-where').replaceChildren(nameNodes(dir));
    $('name-save').textContent = action;
    $('name-hint').textContent = '';
    field.value = start;
  }, () => {
    field.focus();
    const dot = start.lastIndexOf('.');
    field.setSelectionRange(0, dot > 0 ? dot : start.length);
  });
  $('name-form').removeEventListener('submit', check);
  return answer === 'save' ? field.value : null;
}

async function newFolder() {
  if (state.home === null) return;
  const dir = state.path;
  const name = await nameDialog({ title: 'New folder', dir, action: 'Create' });
  if (name === null) return;
  try { await change(() => state.session.mkdir(join(dir, name))); say(''); } catch (error) { sayWhy(name, error); }
  await changed(dir);
}

async function rename(entry) {
  const name = await nameDialog({ title: 'Rename', dir: entry.dir, action: 'Rename', start: entry.name });
  if (name === null || name === entry.name) return;
  try { await change(() => state.session.rename(entry.path, join(entry.dir, name))); say(''); } catch (error) { sayWhy(entry.name, error); }
  await changed(entry.dir);
}

async function remove(entries) {
  if (!entries.length) return;
  const { dir } = entries[0];
  const one = entries.length === 1 ? entries[0] : null;
  const answer = await ask($('delete-dialog'), () => {
    if (one) $('delete-title').replaceChildren(`Delete ${one.kind === 'link' ? 'the link ' : isFolder(one) ? 'the folder ' : ''}`, nameNodes(one.name), '?');
    else $('delete-title').textContent = `Delete ${entries.length} items?`;
    $('delete-where').replaceChildren(nameNodes(dir));
    const links = entries.some(entry => entry.kind === 'link'), folders = entries.some(entry => entry.kind === 'dir');
    if (one) $('delete-hint').textContent = `${links ? 'Only the link is removed, not what it leads to.' : folders ? 'It is removed from the server only if it is empty.' : 'It is removed from the server.'} This cannot be undone.`;
    else $('delete-hint').textContent = `They are removed from the server, and this cannot be undone.${folders ? ' A folder is removed only when it is empty.' : ''}${links ? ' Of a link only the link is removed, not what it leads to.' : ''}`;
  });
  if (answer !== 'delete') return;
  // Several, or one that has to wait for its turn, show as they go on.
  const item = one && !tray.items.some(unfinished) ? null : transferItem('delete', one ? one.name : `${entries.length} items in ${base(dir) || '/'}`, entries.length, one ? one.path : dir);
  const failed = [];
  let gone = 0;
  for (const entry of entries) {
    if (over() || item?.controller.signal.aborted) break;
    try {
      const options = { started: () => { if (item) begin(item); } };
      await change(() => (entry.kind === 'dir' ? state.session.rmdir(entry.path, options) : state.session.remove(entry.path, options)));
      gone += 1;
      if (state.path === dir) state.selected.delete(entry.name);
    } catch (error) { failed.push([entry, error]); }
    if (item) { item.bar.value = gone + failed.length; if (!one) item.detail.textContent = `${gone + failed.length} of ${entries.length}`; }
  }
  if (item) {
    const said = one ? '' : ` · ${gone} of ${entries.length} deleted`;
    if (failed.length) finish(item, 'failed', one ? reasonText(failed[0][1]) : `${failed.length} not deleted${said}`);
    else if (gone < entries.length) finish(item, over() && !item.controller.signal.aborted ? 'failed' : 'cancelled', `Stopped${said}`);
    else finish(item, 'done', 'Deleted');
  }
  if (failed.length === 1) sayWhy(failed[0][0].name, failed[0][1]);
  else if (failed.length) say([`${failed.length} of ${entries.length} were not deleted. `, nameNodes(failed[0][0].name), `: ${reasonText(failed[0][1])}`]);
  else say('');
  await changed(dir);
}

// ── The keyboard ───────────────────────────────────────────────────────────
function keys(event) {
  if (state.session === null || document.querySelector('dialog[open]')) return;
  const typing = event.target.closest('input, textarea');
  if (event.key === 'Backspace' && !typing) { event.preventDefault(); if (state.path !== '/') go(parent(state.path)); return; }
  const tr = event.target.closest('#rows tr');
  if (!tr) return;
  const rows = visible();
  const entry = rows[Number(tr.dataset.index)];
  const write = state.session.mode === 'both';
  switch (event.key) {
    case 'ArrowDown': event.preventDefault(); focusRow(state.active + 1); break;
    case 'ArrowUp': event.preventDefault(); focusRow(state.active - 1); break;
    case 'Home': event.preventDefault(); focusRow(0); break;
    case 'End': event.preventDefault(); focusRow(rows.length - 1); break;
    case 'Enter': event.preventDefault(); openEntry(entry); break;
    case ' ': event.preventDefault(); toggle(entry, !state.selected.has(entry.name)); break;
    case 'F2': if (write && entry.readable) { event.preventDefault(); rename(entry); } break;
    case 'Delete': if (write) { event.preventDefault(); remove(state.selected.size ? rows.filter(item => state.selected.has(item.name)) : [entry].filter(item => item.readable)); } break;
    case 'Escape': state.selected.clear(); paintSelection(); break;
    case 'a': if (event.ctrlKey || event.metaKey) { event.preventDefault(); for (const item of rows) if (item.readable) state.selected.add(item.name); paintSelection(); } break;
    default: break;
  }
}

// ── Dropping files ─────────────────────────────────────────────────────────
function drops() {
  let depth = 0;
  const carriesFiles = event => [...(event.dataTransfer?.types ?? [])].includes('Files');
  const show = on => { $('drop').hidden = !on; };
  document.addEventListener('dragenter', event => {
    if (!carriesFiles(event) || state.session?.mode !== 'both') return;
    depth += 1;
    show(true);
  });
  document.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) show(false); });
  document.addEventListener('dragover', event => {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = state.session?.mode === 'both' ? 'copy' : 'none';
  });
  document.addEventListener('drop', event => {
    if (!carriesFiles(event)) return;
    event.preventDefault();
    depth = 0;
    show(false);
    if (state.session?.mode !== 'both') return;
    const items = [...event.dataTransfer.items];
    const folders = items.some(item => item.webkitGetAsEntry?.()?.isDirectory);
    const files = items.filter(item => item.kind === 'file' && !item.webkitGetAsEntry?.()?.isDirectory).map(item => item.getAsFile()).filter(Boolean);
    if (folders) say('Folders are not uploaded. Drop the files inside them, or make the folder here first.');
    uploadAll(files);
  });
}

// ── Leaving ────────────────────────────────────────────────────────────────
// Disconnect stops what is still moving first, the way each Cancel does, so
// an unfinished upload is removed from the server; then it closes the
// session. Nothing new starts once it is pressed.
async function disconnect() {
  const left = () => tray.items.filter(unfinished);
  const moving = left().filter(item => item.kind !== 'delete').length, deleting = left().length - moving;
  if (moving + deleting) {
    const said = [];
    if (moving) said.push(`${moving === 1 ? 'A transfer is' : `${moving} transfers are`} not finished. Disconnecting cancels ${moving === 1 ? 'it' : 'them'}, and an unfinished upload is removed. Finished files stay as they are.`);
    if (deleting) said.push('A delete is still going on. Disconnecting stops it; what is deleted already stays deleted.');
    if (await ask($('leave-dialog'), () => { $('leave-title').textContent = moving ? 'Stop the transfers and disconnect?' : 'Stop deleting and disconnect?'; $('leave-hint').textContent = said.join(' '); }) !== 'leave') return;
  }
  state.leaving = true;
  $('disconnect').disabled = true;
  $('status').textContent = 'Disconnecting…';
  for (const item of left()) item.controller.abort();
  // Each cancel is answered once the server has let go of the file, and a
  // change on its way is given the time to be answered.
  const until = performance.now() + 3000;
  while ((left().length || state.changes) && performance.now() < until) await new Promise(resolve => setTimeout(resolve, 50));
  state.session.close();
}

// The server's mark, as its cards show it, drawn with DOM calls in its own
// colour; a colour too pale or too deep for the page keeps the plain tile.
const svgNS = 'http://www.w3.org/2000/svg';
function paintServer(name) {
  if (!Object.hasOwn(systems, name)) return;
  const mark = systems[name];
  const svg = document.createElementNS(svgNS, 'svg');
  for (const [key, value] of [['viewBox', '0 0 24 24'], ['aria-hidden', 'true'], ['focusable', 'false'], ['class', mark.path ? 'files-mark' : 'files-mark files-own']]) svg.setAttribute(key, value);
  for (const d of mark.path ? [mark.path] : mark.own) { const path = document.createElementNS(svgNS, 'path'); path.setAttribute('d', d); svg.append(path); }
  const tile = $('server-tile');
  tile.replaceChildren(svg);
  tile.dataset.system = name;
  if (!/^#[0-9A-F]{6}$/.test(mark.color ?? '')) return;
  const channel = i => { const c = parseInt(mark.color.slice(i, i + 2), 16) / 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  const tone = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  if (tone < 0.05) tile.dataset.tone = 'dark'; else if (tone < 0.12) tile.dataset.tone = 'dim'; else if (tone > 0.45) tile.dataset.tone = 'light';
  tile.style.setProperty('--mark', mark.color);
  if (!tile.dataset.tone) document.body.style.setProperty('--folder', mark.color);
}

// The tab says which server, and in the last ten minutes of access with an
// end, how long is left (ADR 0016).
let titleLead = '';
function paintTitle() {
  document.title = `${titleLead}Keybash · Files${state.session ? ` · ${state.session.server.name}` : ''}`;
}

// ── Starting ───────────────────────────────────────────────────────────────
function ended(reason, { lost = false } = {}) {
  opening.ended({ place: $('ended'), lost, ours: reason === notStarted });
  document.body.dataset.stage = 'ended';
  $('disconnect').disabled = true;
  $('status').textContent = 'Ended';
  $('notice').textContent = reason;
  // The ending says why; a word from before it no longer applies.
  say('', true);
  $('ended').hidden = false;
  $('ended-actions').hidden = false;
  // The folder stays in view as it was, but nothing on it answers any more.
  const card = document.querySelector('.files-card'), at = document.activeElement;
  card.inert = true;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  // Why it ended and the ways on are at the top: the page goes there, and a
  // keyboard that was on the folder or on Disconnect goes to Connect again.
  // It sets off once the transfers that ended with the session say so: Safari
  // stops on the way when the page's height changes.
  setTimeout(() => { if (scrollY > 0) scrollTo({ top: 0, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); });
  if (!at || at === document.body || at === $('disconnect') || card.contains(at)) $('reconnect').focus({ preventScroll: true });
}

async function start() {
  for (const th of document.querySelectorAll('.sort')) th.addEventListener('click', () => {
    const key = th.dataset.sort;
    state.sort = { key, down: state.sort.key === key ? !state.sort.down : key !== 'name' };
    paint();
  });
  $('filter').addEventListener('input', () => { state.filter = $('filter').value; paint(); });
  $('refresh').addEventListener('click', refresh);
  $('new-folder').addEventListener('click', newFolder);
  $('name-cancel').addEventListener('click', () => $('name-dialog').close('cancel'));
  $('upload').addEventListener('click', () => $('upload-input').click());
  $('upload-input').addEventListener('change', () => { const files = [...$('upload-input').files]; $('upload-input').value = ''; uploadAll(files); });
  $('pick-all').addEventListener('change', () => {
    state.selected.clear();
    if ($('pick-all').checked) for (const entry of visible()) if (entry.readable) state.selected.add(entry.name);
    paintSelection();
  });
  $('selection-clear').addEventListener('click', () => { state.selected.clear(); paintSelection(); });
  $('selection-download').addEventListener('click', () => downloadAll(visible().filter(entry => state.selected.has(entry.name))));
  $('selection-delete').addEventListener('click', () => remove(visible().filter(entry => state.selected.has(entry.name))));
  $('transfers-fold').addEventListener('click', () => {
    const tray = $('transfers');
    const folded = tray.toggleAttribute('data-folded');
    $('transfers-fold').setAttribute('aria-expanded', String(!folded));
  });
  $('transfers-clear').addEventListener('click', () => {
    tray.items = tray.items.filter(item => { const keep = item.li.dataset.state === 'running'; if (!keep) item.li.remove(); return keep; });
    paintTray();
  });
  $('reconnect').addEventListener('click', () => location.reload());
  $('disconnect').addEventListener('click', () => { void disconnect(); });
  document.addEventListener('keydown', keys);
  drops();
  // When access to this account ends, on the bar, said ten minutes and one
  // minute before, and when an administrator changes it (ADR 0016).
  followEnd({ account: document.body.dataset.account ?? '', pill: $('session-ends'), say: text => say(text, true), lead: text => { titleLead = text; paintTitle(); }, ended: () => document.body.dataset.stage === 'ended',
    rows: rows => { const row = Array.isArray(rows) ? rows.find(item => item?.account === document.body.dataset.account) : null; if (typeof row?.name === 'string' && row.name && typeof row.username === 'string' && row.username) opening.name(row.name, row.username); } });

  opening.made(2);
  try {
    state.session = await openFiles(document.body.dataset.account ?? '', {
      ended,
      quiet: () => { $('status').textContent = 'No answer'; $('status').classList.add('waiting'); say(quietMessage, true); },
      back: () => { $('status').textContent = 'Connected'; $('status').classList.remove('waiting'); say(backMessage, true); }
    });
  } catch (error) {
    ended(error?.message || 'Files could not be opened.');
    return;
  }
  const { server, account, mode } = state.session;
  $('server-name').textContent = server.name;
  $('server-account').textContent = `${account}@${server.address}`;
  paintServer(server.system);
  document.body.dataset.mode = mode;
  $('mode-words').textContent = mode === 'both' ? 'Upload and download' : 'Download only';
  $('mode').hidden = false;
  $('readonly-note').hidden = mode === 'both';
  document.body.dataset.stage = 'ready';
  opening.ready();
  $('status').textContent = 'Connected';
  $('disconnect').disabled = false;
  // An empty path is the account's home folder, as the server names it.
  await go('');
}

start();
