// Characters that draw nothing, or that turn the text after them: Unicode's
// control and format characters, its line and paragraph separators, and all it
// calls default ignorable. Two names that differ only in one look the same,
// and a line can read as another, so a page shows each as a mark with its
// number. The server keeps the same rule (internal/unseen).
const unseen = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const each = new RegExp(unseen, 'gu');
const number = char => `U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;

export const hasUnseen = text => unseen.test(text);
export const replaceUnseen = (text, by) => text.replace(each, by);
// As plain text, for a title or a label that holds no marks.
export const inWords = text => replaceUnseen(text, char => `[${number(char)}]`);
// As text and marks, for a page. A character in keep stays as it is.
export function withMarks(text, title, keep = '') {
  const out = document.createDocumentFragment();
  let from = 0;
  for (const { 0: char, index } of text.matchAll(each)) {
    if (keep.includes(char)) continue;
    if (index > from) out.append(text.slice(from, index));
    const mark = document.createElement('span');
    mark.className = 'ctl'; mark.textContent = number(char); mark.title = title;
    out.append(mark); from = index + char.length;
  }
  if (from < text.length) out.append(text.slice(from));
  return out;
}
