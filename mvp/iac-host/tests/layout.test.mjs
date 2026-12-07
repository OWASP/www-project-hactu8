import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/layout.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { defaultLayout, parseLayoutPreferences, togglePanel, toggleFocus } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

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
  assert.deepEqual(focused.panels, initial.panels);
  assert.deepEqual(toggleFocus(focused), initial);
});

test('expanding a panel in focus mode exits focus without changing other preferences', () => {
  const initial = { panels: { ...defaultLayout, navigation: true, learning: true }, focus: true };
  const expanded = togglePanel(initial, 'learning');
  assert.equal(expanded.focus, false);
  assert.deepEqual(expanded.panels, { ...defaultLayout, navigation: true });
  assert.deepEqual(togglePanel(expanded, 'learning').panels, initial.panels);
});
