import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

const source = await readFile(new URL('../src/components/ViewActions.tsx', import.meta.url), 'utf8');
const js = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, jsx: ts.JsxEmit.React },
}).outputText;
globalThis.React = React;
const { default: ViewActions } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('Assistant action appears only when supplied and remains accessible when disabled', () => {
  const controls = { focus: false, onToggleFocus() {} };
  const withoutAssistant = renderToStaticMarkup(React.createElement(ViewActions, { controls }));
  assert.doesNotMatch(withoutAssistant, /Ask Assistant/);
  const withAssistant = renderToStaticMarkup(React.createElement(ViewActions, {
    controls, assistant: { onClick() {}, disabled: true, title: 'Enable the assistant in Settings' },
  }));
  assert.match(withAssistant, /aria-label="Ask Assistant"/);
  assert.match(withAssistant, /disabled=""/);
  assert.match(withAssistant, /title="Enable the assistant in Settings"/);
});

test('focus icon exposes its current state and restore action', () => {
  const controls = { focus: true, onToggleFocus() {} };
  const markup = renderToStaticMarkup(React.createElement(ViewActions, { controls }));
  assert.match(markup, /aria-label="Exit focus mode"/);
  assert.match(markup, /aria-pressed="true"/);
});
