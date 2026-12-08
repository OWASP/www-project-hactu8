import type { ChatContext, ChatMessage, ChatSession, CopilotTab, DocumentRef, SourceType } from '../types/copilot';

export const CHAT_STORAGE_KEY = 'hactu8-assistant-chats-v1';
const tabs: CopilotTab[] = ['chat', 'assist', 'owasp', 'project'];

export interface StoredChats {
  version: 1;
  activeChatId: string;
  chats: ChatSession[];
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function tab(value: unknown): value is CopilotTab {
  return typeof value === 'string' && tabs.some(item => item === value);
}

function sourceType(value: unknown): value is SourceType | 'unknown' {
  return value === 'user_upload' || value === 'owasp' || value === 'url' || value === 'project' || value === 'unknown';
}

function readSource(value: unknown): DocumentRef {
  if (!record(value) || typeof value.id !== 'string' || typeof value.title !== 'string' ||
      typeof value.relevance !== 'number') throw new Error('Invalid chat source');
  const kind = value.sourceType ?? value.source_type;
  if (!sourceType(kind)) throw new Error('Invalid chat source type');
  return { id: value.id, title: value.title, sourceType: kind, relevance: value.relevance };
}

function readMessage(value: unknown): ChatMessage {
  if (!record(value) || typeof value.id !== 'string' || (value.role !== 'user' && value.role !== 'assistant') ||
      typeof value.content !== 'string' || typeof value.timestamp !== 'string' ||
      Number.isNaN(Date.parse(value.timestamp)) ||
      (value.contextLabel !== undefined && typeof value.contextLabel !== 'string') ||
      (value.requestContext !== undefined && typeof value.requestContext !== 'string') ||
      (value.isError !== undefined && typeof value.isError !== 'boolean') ||
      (value.feedback !== undefined && value.feedback !== 'up' && value.feedback !== 'down') ||
      (value.sources !== undefined && !Array.isArray(value.sources))) throw new Error('Invalid chat message');
  return {
    id: value.id, role: value.role, content: value.content, timestamp: new Date(value.timestamp),
    contextLabel: value.contextLabel, requestContext: value.requestContext,
    isError: value.isError, feedback: value.feedback,
    sources: Array.isArray(value.sources) ? value.sources.map(readSource) : undefined,
  };
}

function readContext(value: unknown): ChatContext | null {
  if (value === null) return null;
  if (!record(value) || typeof value.label !== 'string' || typeof value.content !== 'string' ||
      typeof value.summaryOnly !== 'boolean') throw new Error('Invalid chat context');
  return { label: value.label, content: value.content, summaryOnly: value.summaryOnly };
}

function readChat(value: unknown): ChatSession {
  if (!record(value) || typeof value.id !== 'string' || !value.id || typeof value.title !== 'string' ||
      (value.titleEdited !== undefined && typeof value.titleEdited !== 'boolean') ||
      !tab(value.activeTab) || typeof value.chatDraft !== 'string' || !record(value.chatHistory)) {
    throw new Error('Invalid chat');
  }
  const history = value.chatHistory;
  if (!Array.isArray(history.chat) || !Array.isArray(history.assist) ||
      !Array.isArray(history.owasp) || !Array.isArray(history.project)) throw new Error('Invalid chat history');
  return {
    id: value.id, title: value.title, titleEdited: value.titleEdited ?? false,
    activeTab: value.activeTab, chatDraft: value.chatDraft,
    attachedContext: readContext(value.attachedContext),
    chatHistory: {
      chat: history.chat.map(readMessage),
      assist: history.assist.map(readMessage),
      owasp: history.owasp.map(readMessage),
      project: history.project.map(readMessage),
    },
  };
}

export function newChatSession(activeTab: CopilotTab = 'chat'): ChatSession {
  return {
    id: crypto.randomUUID(), title: 'New chat', titleEdited: false, activeTab, chatDraft: '', attachedContext: null,
    chatHistory: { chat: [], assist: [], owasp: [], project: [] },
  };
}

export function readChats(raw: string): StoredChats {
  const value: unknown = JSON.parse(raw);
  if (!record(value) || value.version !== 1 || typeof value.activeChatId !== 'string' ||
      !Array.isArray(value.chats) || value.chats.length === 0) throw new Error('Invalid chat store');
  const chats = value.chats.map(readChat);
  if (new Set(chats.map(item => item.id)).size !== chats.length ||
      !chats.some(item => item.id === value.activeChatId)) throw new Error('Invalid chat identifiers');
  return { version: 1, activeChatId: value.activeChatId, chats };
}
