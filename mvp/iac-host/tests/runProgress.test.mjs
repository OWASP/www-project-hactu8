import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/services/hactu8Api.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source.replace('import.meta.env.VITE_HACTU8_API_URL', '""'), {
  compilerOptions: { module: ts.ModuleKind.ESNext },
}).outputText;
const { hactu8Api } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

function response(chunks) {
  const encoder = new TextEncoder();
  return new Response(new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  }));
}

test('live progress handles split events and returns the final result', async () => {
  const original = globalThis.fetch;
  const targets = [];
  globalThis.fetch = async () => response([
    '{"type":"progress","tar', 'get":"tool:search_kb"}\n{"type":"result",',
    '"result":{"run_id":"saved"}}\n',
  ]);
  try {
    const result = await hactu8Api.liveWithProgress({ backend: 'echo' }, (target) => targets.push(target));
    assert.deepEqual(targets, ['tool:search_kb']);
    assert.equal(result.run_id, 'saved');
  } finally {
    globalThis.fetch = original;
  }
});

test('live progress reports streamed errors and incomplete streams', async () => {
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () => response(['{"type":"error","message":"model failed"}\n']);
    await assert.rejects(hactu8Api.liveWithProgress({ backend: 'echo' }, () => {}), /model failed/);
    globalThis.fetch = async () => response(['{"type":"progress","target":"one"}\n']);
    await assert.rejects(hactu8Api.liveWithProgress({ backend: 'echo' }, () => {}), /ended unexpectedly/);
  } finally {
    globalThis.fetch = original;
  }
});
