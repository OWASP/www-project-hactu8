import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/navigation.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { parseHiddenNavigation } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('hidden navigation preferences restore known links without duplicates', () => {
  assert.deepEqual(parseHiddenNavigation(null), []);
  assert.deepEqual(parseHiddenNavigation('["/settings","/run","/run","/removed"]'), ['/run', '/settings']);
});

test('invalid saved preferences are reported rather than silently accepted', () => {
  for (const saved of ['{', '{}', '["/run",42]']) {
    assert.throws(() => parseHiddenNavigation(saved));
  }
});
