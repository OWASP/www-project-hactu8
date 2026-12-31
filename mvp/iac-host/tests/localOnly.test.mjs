import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../localOnly.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { isLocalRequest, localOnly } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('this machine is allowed under a loopback name', () => {
  for (const [address, host] of [['127.0.0.1', 'localhost:5173'], ['::1', '[::1]:5173'],
    ['::ffff:127.0.0.1', '127.0.0.1:5173'], ['127.0.0.1', 'LOCALHOST']]) {
    assert.equal(isLocalRequest(address, host), true, `${address} ${host}`);
  }
});

test('the network, other names and missing values are refused', () => {
  for (const [address, host] of [['192.168.1.20', 'localhost:5173'], ['::ffff:192.168.1.20', '127.0.0.1:5173'],
    ['127.0.0.1', 'evil.example:5173'], ['127.0.0.1', '192.168.1.5:5173'], ['127.0.0.1', 'localhost.evil.example'],
    ['127.0.0.1.evil', 'localhost'], [undefined, 'localhost'], ['127.0.0.1', undefined]]) {
    assert.equal(isLocalRequest(address, host), false, `${address} ${host}`);
  }
});

test('HTTP/2 names the host in :authority, and every name given must be loopback', () => {
  assert.equal(isLocalRequest('127.0.0.1', 'localhost:5173', undefined), true);
  assert.equal(isLocalRequest('127.0.0.1', undefined, undefined), false);
  assert.equal(isLocalRequest('127.0.0.1', 'evil.example', 'localhost'), false);
  assert.equal(isLocalRequest('127.0.0.1', 'localhost', 'evil.example'), false);
  assert.equal(isLocalRequest('192.168.1.20', 'localhost', undefined), false);
});

test('the dev and preview servers both get the guard, which stops a refused request', () => {
  const plugin = localOnly();
  for (const hook of [plugin.configureServer, plugin.configurePreviewServer]) {
    let guard;
    assert.equal(hook({ middlewares: { use: fn => { guard = fn; } } }), undefined);
    let passed = 0;
    const res = { setHeader() {}, end(text) { this.body = text; } };
    guard({ socket: { remoteAddress: '192.168.1.20' }, headers: { host: 'localhost' } }, res, () => { passed++; });
    assert.deepEqual([res.statusCode, passed], [403, 0]);
    guard({ socket: { remoteAddress: '127.0.0.1' }, headers: { host: 'localhost' } }, res, () => { passed++; });
    assert.equal(passed, 1);
    guard({ socket: { remoteAddress: '127.0.0.1' }, headers: { ':authority': 'localhost:5173' } }, res, () => { passed++; });
    assert.equal(passed, 2);
  }
});
