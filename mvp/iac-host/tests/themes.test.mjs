import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/themes.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { THEMES, parseTheme, themeAttribute } = await import(`data:text/javascript,${encodeURIComponent(js)}`);
const css = await readFile(new URL('../src/index.css', import.meta.url), 'utf8');

test('stored values parse to a known theme, with the legacy value migrated', () => {
  assert.equal(parseTheme(null), 'system');
  assert.equal(parseTheme('basic'), 'system');
  assert.equal(parseTheme('nonsense'), 'system');
  for (const { id } of THEMES) assert.equal(parseTheme(id), id);
});

test('only the system theme leaves the attribute off', () => {
  assert.equal(themeAttribute('system'), null);
  assert.equal(themeAttribute('contrast'), 'contrast');
});

test('every explicit theme has a palette in the stylesheet', () => {
  for (const { id } of THEMES.filter(theme => theme.id !== 'system' && theme.id !== 'dark')) {
    assert.match(css, new RegExp(`\\[data-theme="${id}"\\] \\{[^}]*--iac-bg`));
  }
});

test('Monokai and Red are selectable themes with matching swatches', () => {
  for (const id of ['monokai', 'red']) {
    assert.ok(THEMES.some(theme => theme.id === id));
    assert.match(css, new RegExp(`\\.theme-swatch-${id} i:nth-child\\(1\\)`));
  }
});

test('holiday themes are selectable and each has a swatch', () => {
  for (const id of ['christmas', 'hanukkah', 'kwanzaa']) {
    assert.ok(THEMES.some(theme => theme.id === id));
    assert.match(css, new RegExp(`\\.theme-swatch-${id} i:nth-child\\(1\\)`));
  }
  assert.match(css, /\.theme-swatch-christmas i:nth-child\(1\) \{ background: #166534; \}/);
  assert.match(css, /\.theme-swatch-christmas i:nth-child\(2\) \{ background: #dc2626; \}/);
  assert.match(css, /\.theme-swatch-christmas i:nth-child\(3\) \{ background: #22c55e; \}/);
});
