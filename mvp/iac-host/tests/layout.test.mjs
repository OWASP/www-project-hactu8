import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/layout.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { defaultLayout, parseLayoutPreferences, persistedPreferences, togglePanel, toggleFocus } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('legacy compact-header preference is discarded without changing panel preferences', () => {
  const saved = '{"header":true,"navigation":true,"learning":false,"results":true}';
  const panels = parseLayoutPreferences(saved);
  assert.deepEqual(panels, { navigation: true, learning: false, results: true });
  assert.equal(JSON.stringify(panels).includes('header'), false);
});

test('focus mode restores individual panel preferences', () => {
  const initial = { panels: { ...defaultLayout, navigation: true, results: true }, focus: false };
  const focused = toggleFocus(initial);
  assert.equal(focused.focus, true);
  assert.deepEqual(persistedPreferences(focused), initial.panels);
  assert.deepEqual(toggleFocus(focused), initial);
});

test('focus mode collapses every panel and expanding one keeps focus', () => {
  const initial = { panels: defaultLayout, focus: false };
  const focused = toggleFocus(initial);
  assert.deepEqual(focused.panels, { navigation: true, learning: true, results: true });
  const expanded = togglePanel(focused, 'learning');
  assert.equal(expanded.focus, true);
  assert.deepEqual(expanded.panels, { navigation: true, learning: false, results: true });
  assert.deepEqual(persistedPreferences(expanded), initial.panels);
  assert.deepEqual(toggleFocus(expanded), initial);
});
