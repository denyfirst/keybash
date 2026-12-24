import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';

// Browsers read a field's pattern with the v flag, and leave the whole check
// out when it is not valid there: "-" in a class must be written "\-".
test('every pattern on the pages is one browsers can read', () => {
  const pages = readdirSync(new URL('.', import.meta.url)).filter(name => name.endsWith('.html'));
  const found = pages.flatMap(name => [...readFileSync(new URL(name, import.meta.url), 'utf8').matchAll(/\spattern="([^"]*)"/g)].map(match => [name, match[1]]));
  assert.ok(found.length >= 7, `only ${found.length} patterns found`);
  for (const [name, pattern] of found) assert.doesNotThrow(() => new RegExp(`^(?:${pattern})$`, 'v'), `${name}: ${pattern}`);
});

// The username fields take what the gateway takes (usernameInput).
test('the username patterns take a username and nothing else', () => {
  const login = readFileSync(new URL('custody-login.html', import.meta.url), 'utf8');
  const patterns = [...login.matchAll(/ name="username"[^>]* pattern="([^"]*)"/g)].map(match => new RegExp(`^(?:${match[1]})$`, 'v'));
  assert.equal(patterns.length, 3);
  for (const pattern of patterns) {
    for (const name of ['alice', 'a', 'a.b-c_9', '-', 'x'.repeat(64)]) assert.match(name, pattern);
    for (const name of ['', 'Alice', 'a b', 'a/b', 'a\\b', 'é', 'x'.repeat(65)]) assert.doesNotMatch(name, pattern);
  }
});
