import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import test from 'node:test';
import ts from 'typescript';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const source = await readFile(new URL('../src/services/chatStorage.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { newChatSession, readChats } = await import(`data:text/javascript,${encodeURIComponent(js)}`);

test('round-trips conversations, drafts, attached run data and API sources', () => {
  const first = newChatSession();
  const second = newChatSession('project');
  first.chatDraft = 'draft';
  first.attachedContext = { label: 'run', content: '{"run_id":"run"}', summaryOnly: false };
  first.chatHistory.chat.push({
    id: 'message', role: 'assistant', content: 'reply', timestamp: new Date('2026-01-01T00:00:00Z'),
    sources: [{ id: 'doc', title: 'Document', source_type: 'unknown', relevance: 0.9 }],
  });
  first.chatHistory.chat.push({
    id: 'prompt', role: 'user', content: 'question', requestContext: '{"type":"lab catalog"}',
    timestamp: new Date('2026-01-01T00:01:00Z'),
  });
  const store = readChats(JSON.stringify({ version: 1, activeChatId: first.id, chats: [first, second] }));
  assert.notEqual(first.id, second.id);
  assert.equal(store.activeChatId, first.id);
  assert.equal(store.chats[0].chatDraft, 'draft');
  assert.deepEqual(store.chats[0].attachedContext, first.attachedContext);
  assert.equal(store.chats[0].chatHistory.chat[0].timestamp.toISOString(), '2026-01-01T00:00:00.000Z');
  assert.equal(store.chats[0].chatHistory.chat[0].sources[0].sourceType, 'unknown');
  assert.equal(store.chats[0].chatHistory.chat[1].requestContext, '{"type":"lab catalog"}');
  assert.equal(store.chats[1].activeTab, 'project');
});

test('rejects invalid storage rather than treating it as an empty chat list', () => {
  const chat = newChatSession();
  assert.throws(() => readChats('{bad json'));
  assert.throws(() => readChats(JSON.stringify({ version: 2, activeChatId: chat.id, chats: [chat] })));
  assert.throws(() => readChats(JSON.stringify({ version: 1, activeChatId: 'missing', chats: [chat] })));
  assert.throws(() => readChats(JSON.stringify({ version: 1, activeChatId: chat.id, chats: [chat, chat] })));
  chat.chatHistory.chat.push({ id: 'bad', role: 'assistant', content: 'reply', timestamp: 'invalid' });
  assert.throws(() => readChats(JSON.stringify({ version: 1, activeChatId: chat.id, chats: [chat] })));
  chat.chatHistory.chat = [{
    id: 'bad-context', role: 'user', content: 'question', requestContext: 42, timestamp: new Date(),
  }];
  assert.throws(() => readChats(JSON.stringify({ version: 1, activeChatId: chat.id, chats: [chat] })));
});

test('preserves edited titles and accepts chats saved before title editing was added', () => {
  const renamed = newChatSession();
  renamed.title = 'My analysis';
  renamed.titleEdited = true;
  const old = newChatSession();
  delete old.titleEdited;
  const store = readChats(JSON.stringify({ version: 1, activeChatId: renamed.id, chats: [renamed, old] }));
  assert.equal(store.chats[0].title, 'My analysis');
  assert.equal(store.chats[0].titleEdited, true);
  assert.equal(store.chats[1].titleEdited, false);
  renamed.titleEdited = 'invalid';
  assert.throws(() => readChats(JSON.stringify({ version: 1, activeChatId: renamed.id, chats: [renamed] })));
});
