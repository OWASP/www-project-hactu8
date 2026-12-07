import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/services/assistantConsent.ts', import.meta.url), 'utf8');
const mock = `data:text/javascript,${encodeURIComponent(`
  export const loadModelProviderState = () => globalThis.testConfig;
  export const getDefaultProviderConfig = value => value;
`)}`;
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } })
  .outputText.replace("'./modelProviderService'", `'${mock}'`);
const { confirmAssistantSpend } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('spend consent is shared for the session, denied requests do not save it, and model changes prompt again', () => {
  const saved = new Map();
  let approved = false;
  let prompts = 0;
  globalThis.testConfig = { id: 'one', providerId: 'provider', model: 'model', updatedAt: '1' };
  globalThis.sessionStorage = {
    getItem: key => saved.get(key) ?? null,
    setItem: (key, value) => saved.set(key, value),
  };
  globalThis.window = { confirm: () => { prompts++; return approved; } };
  assert.equal(confirmAssistantSpend(), false);
  assert.equal(saved.size, 0);
  approved = true;
  assert.equal(confirmAssistantSpend(), true);
  assert.equal(confirmAssistantSpend(), true);
  assert.equal(prompts, 2);
  globalThis.testConfig = { ...globalThis.testConfig, model: 'other' };
  assert.equal(confirmAssistantSpend(), true);
  assert.equal(prompts, 3);
});

test('storage failures do not approve model usage', () => {
  globalThis.sessionStorage = { getItem: () => { throw new Error('storage blocked'); } };
  const originalError = console.error;
  console.error = () => {};
  try {
    assert.throws(() => confirmAssistantSpend(), /Enable session storage/);
  } finally {
    console.error = originalError;
  }
});
