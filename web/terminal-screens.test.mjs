import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { file, screens } from './terminal-screens.mjs';

test('the answers the gateway\'s model is held to are this xterm.js\'s own', () => {
  const kept = readFileSync(file, 'utf8').split('\n').filter(Boolean), now = screens();
  assert.ok(now.length > 500, `${now.length} screens`);
  assert.equal(kept.length, now.length);
  now.forEach((line, i) => assert.equal(kept[i], line, `run node web/terminal-screens.mjs --write, then go test ./internal/terminalweb (${JSON.parse(line).name})`));
});
