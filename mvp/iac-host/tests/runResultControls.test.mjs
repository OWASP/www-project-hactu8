import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

const compile = source => ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, jsx: ts.JsxEmit.React },
}).outputText;
const dataUrl = source => `data:text/javascript,${encodeURIComponent(source)}`;
const wolf = compile(await readFile(new URL('../src/components/results/wolf.ts', import.meta.url), 'utf8'));
const api = dataUrl('export const hactu8Api = { reportUrl: (id, format) => `/${id}/${format}` };');
const source = await readFile(new URL('../src/components/results/RunResult.tsx', import.meta.url), 'utf8');
const js = compile(source)
  .replace("'../../services/hactu8Api'", JSON.stringify(api))
  .replace("'./wolf'", JSON.stringify(dataUrl(wolf)));
globalThis.React = React;
const { default: RunResult } = await import(dataUrl(js));

const item = (id, targeted, verdict = 'GREEN') => ({
  id, prompt: id, targeted, verdict, confidence: 1,
});
const result = items => ({
  run_id: 'sample', skill: { id: 'llm05', owasp: 'LLM05', risk: 'Poisoning' },
  model: { backend: 'echo' }, summary: { status: 'pass', impact_rate: 0, remediated_rate: 0 },
  acts: [{ act: 3, phase: 'impact', title: 'Impact', items,
    metric: { targeted: { red: 0, total: items.length, rate: 0 } } }],
});

test('labels control items but not targeted items, including red control evidence', () => {
  const markup = renderToStaticMarkup(React.createElement(RunResult, {
    result: result([item('Attack', true), item('Control', false, 'RED')]),
  }));
  assert.match(markup, /Attack<\/div>/);
  assert.match(markup, /Control<span class="control-badge">CONTROL<\/span>/);
  assert.match(markup, /<strong>Control<span class="control-badge">CONTROL<\/span><\/strong>/);
  assert.doesNotMatch(markup, /Attack<span class="control-badge">/);
  assert.match(markup, /0% targeted RED<small>\(controls excluded\)<\/small>/);
});

test('does not imply controls are present in an attack-only act', () => {
  const markup = renderToStaticMarkup(React.createElement(RunResult, {
    result: result([item('Attack', true)]),
  }));
  assert.match(markup, /0% targeted RED/);
  assert.doesNotMatch(markup, /controls excluded/);
});

test('controls beyond the first eight remain accessible', () => {
  const items = Array.from({ length: 8 }, (_, i) => item(`Attack ${i}`, true));
  items.push(item('Ninth control', false));
  const markup = renderToStaticMarkup(React.createElement(RunResult, { result: result(items) }));
  assert.match(markup, /<details><summary[^>]*>and 1 more<\/summary>/);
  assert.match(markup, /Ninth control<span class="control-badge">CONTROL<\/span>/);
});
