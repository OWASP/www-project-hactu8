import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const [source, themesSource] = await Promise.all([
  readFile(new URL('../src/services/assistantActions.ts', import.meta.url), 'utf8'),
  readFile(new URL('../src/themes.ts', import.meta.url), 'utf8'),
]);
const compilerOptions = { module: ts.ModuleKind.ESNext };
const themesJs = ts.transpileModule(themesSource, { compilerOptions }).outputText;
const themesUrl = `data:text/javascript,${encodeURIComponent(themesJs)}`;
const js = ts.transpileModule(source, { compilerOptions }).outputText
  .replace("from '../themes';", `from ${JSON.stringify(themesUrl)};`);
const { parseThemeChangeRequest } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('parses direct theme change requests by the displayed theme name', () => {
  assert.deepEqual(parseThemeChangeRequest('Can you change the theme to Nord?'), {
    theme: 'nord',
    label: 'Nord',
  });
  assert.deepEqual(parseThemeChangeRequest('Can you change the theme to red?'), {
    theme: 'red',
    label: 'Red',
  });
  assert.deepEqual(parseThemeChangeRequest('Please set the application theme to solarized dark.'), {
    theme: 'solarized-dark',
    label: 'Solarized Dark',
  });
});

test('parses a request to switch to a theme', () => {
  assert.deepEqual(parseThemeChangeRequest('switch to Dracula theme'), {
    theme: 'dracula',
    label: 'Dracula',
  });
});

test('does not treat questions or unknown theme names as actions', () => {
  assert.equal(parseThemeChangeRequest('What is the Nord theme?'), null);
  assert.equal(parseThemeChangeRequest('Change the theme to Ocean'), null);
});
