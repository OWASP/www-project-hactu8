import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/chatActions.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { nextFeedback, splitForEdit, splitForRegenerate, canRegenerate } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

const msg = (id, role) => ({ id, role, content: id });

test('feedback toggles off when the same rating is chosen and switches otherwise', () => {
  assert.equal(nextFeedback(undefined, 'up'), 'up');
  assert.equal(nextFeedback('up', 'up'), undefined);
  assert.equal(nextFeedback('up', 'down'), 'down');
});

test('regenerate drops the last prompt and its answer', () => {
  const history = [msg('u1', 'user'), msg('a1', 'assistant'), msg('u2', 'user'), msg('a2', 'assistant')];
  const split = splitForRegenerate(history);
  assert.equal(split.prompt.id, 'u2');
  assert.deepEqual(split.remaining.map(m => m.id), ['u1', 'a1']);
  assert.equal(splitForRegenerate([msg('a', 'assistant')]), null);
  assert.equal(splitForRegenerate([]), null);
});

test('editing branches before the selected prompt without changing original history', () => {
  const history = [msg('u1', 'user'), msg('a1', 'assistant'), msg('u2', 'user'), msg('a2', 'assistant')];
  const split = splitForEdit(history, 'u1');
  assert.deepEqual(split.remaining.map(m => m.id), []);
  assert.equal(split.prompt.id, 'u1');
  assert.deepEqual(history.map(m => m.id), ['u1', 'a1', 'u2', 'a2']);
  assert.equal(splitForEdit(history, 'a1'), null);
  assert.equal(splitForEdit(history, 'missing'), null);
});

test('only the final assistant reply can be regenerated, and not while busy', () => {
  const history = [msg('u1', 'user'), msg('a1', 'assistant'), msg('u2', 'user'), msg('a2', 'assistant')];
  assert.equal(canRegenerate(history, 3, false), true);
  assert.equal(canRegenerate(history, 1, false), false);
  assert.equal(canRegenerate(history, 3, true), false);
  assert.equal(canRegenerate(history.slice(0, 3), 2, false), false);
});
