/**
 * Context provider for the IAC Copilot feature.
 * Manages copilot state, chat history, and document operations.
 */
import { splitForEdit, splitForRegenerate } from '../chatActions';
import React, { useState, useCallback, useEffect, useRef } from 'react';
import type {
  CopilotState,
  CopilotContextValue,
  CopilotTab,
  ChatMessage,
  CopilotDocument,
  ChatContext,
  ChatSession,
  SourceType,
} from '../types/copilot';
import copilotService from '../services/copilotService';
import { useFeatureFlags } from './FeatureFlagContext';
import { CopilotContext } from './CopilotContext';
import { CHAT_STORAGE_KEY, newChatSession, readChats } from '../services/chatStorage';
import { confirmAssistantSpend } from '../services/assistantConsent';
import { parseThemeChangeRequest } from '../services/assistantActions';
import { MAX_HACTU8_CONTEXT_CHARS } from '../types/copilot';
import { useTheme } from './ThemeContext';
import type { StoredChats } from '../services/chatStorage';

type RuntimeState = Pick<CopilotState, 'isExpanded' | 'documents' | 'isLoading' | 'isPreparingChat' | 'isSyncing' | 'error'>;

const defaultState: RuntimeState = {
  isExpanded: true,
  documents: [],
  isLoading: false,
  isPreparingChat: false,
  isSyncing: false,
  error: null,
};

// Storage key for persisting state
const STORAGE_KEY = 'iac-copilot-state';

/**
 * Generate a unique ID for messages.
 */
function generateMessageId(): string {
  return `msg_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`;
}

/**
 * Load persisted state from localStorage.
 */
function loadPersistedState(): Partial<CopilotState> {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      const parsed = JSON.parse(stored);
      return {
        isExpanded: parsed.isExpanded ?? defaultState.isExpanded,
        activeTab: ['chat', 'assist', 'owasp', 'project'].includes(parsed.activeTab)
          ? parsed.activeTab : 'chat',
      };
    }
  } catch (error) {
    console.error('Error loading copilot state:', error);
  }
  return {};
}

function loadChats(activeTab: CopilotTab): { value: StoredChats; raw: string | null; error: string | null } {
  try {
    const raw = localStorage.getItem(CHAT_STORAGE_KEY);
    if (raw !== null) return { value: readChats(raw), raw, error: null };
    const chat = newChatSession(activeTab);
    return { value: { version: 1, activeChatId: chat.id, chats: [chat] }, raw: null, error: null };
  } catch (error) {
    console.error('Unable to load saved assistant chats:', error);
    const chat = newChatSession(activeTab);
    return {
      value: { version: 1, activeChatId: chat.id, chats: [chat] }, raw: null,
      error: 'Saved chats could not be loaded. Existing storage will not be overwritten; new changes are not saved.',
    };
  }
}

/**
 * Save state to localStorage.
 */
function savePersistedState(state: Partial<CopilotState>): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      isExpanded: state.isExpanded,
      activeTab: state.activeTab,
    }));
  } catch (error) {
    console.error('Error saving copilot state:', error);
  }
}

/**
 * Document as returned by the API (snake_case or camelCase, by endpoint).
 */
interface ApiDocument {
  id: string;
  title: string;
  category?: string;
  description?: string;
  source_type?: SourceType;
  sourceType?: SourceType;
  source_url?: string;
  sourceUrl?: string;
  content_hash?: string;
  contentHash?: string;
  file_name?: string;
  fileName?: string;
  file_size?: number;
  fileSize?: number;
  mime_type?: string;
  mimeType?: string;
  created_at?: string;
  createdAt?: string;
  updated_at?: string;
  updatedAt?: string;
}

/**
 * Provider component for the Copilot context.
 */
export const CopilotProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { flags } = useFeatureFlags();
  const { setTheme } = useTheme();
  const copilotEnabled = flags.copilot?.enabled ?? false;
  const enabledRef = useRef(copilotEnabled);
  enabledRef.current = copilotEnabled;
  const defaultExpanded = flags.copilot?.defaultExpanded ?? true;

  // Initialize state with persisted values
  const [state, setState] = useState<RuntimeState>(() => {
    const persisted = loadPersistedState();
    return {
      ...defaultState,
      isExpanded: persisted.isExpanded ?? defaultExpanded,
    };
  });
  const [initialChats] = useState(() => loadChats(loadPersistedState().activeTab ?? 'chat'));
  const [chatStore, setChatStore] = useState(initialChats.value);
  const [chatStorageError, setChatStorageError] = useState(initialChats.error);
  const lastStoredChats = useRef(initialChats.raw);
  const storageBlocked = useRef(Boolean(initialChats.error));
  const activeChat = chatStore.chats.find(chat => chat.id === chatStore.activeChatId);
  if (!activeChat) throw new Error('Active assistant chat is missing');

  useEffect(() => {
    if (storageBlocked.current) return;
    try {
      if (localStorage.getItem(CHAT_STORAGE_KEY) !== lastStoredChats.current) {
        storageBlocked.current = true;
        setChatStorageError('Chats changed in another tab. Reload this tab; changes here are not being saved.');
        return;
      }
      const raw = JSON.stringify(chatStore);
      localStorage.setItem(CHAT_STORAGE_KEY, raw);
      lastStoredChats.current = raw;
      setChatStorageError(null);
    } catch (error) {
      console.error('Unable to save assistant chats:', error);
      setChatStorageError('Chats could not be saved in this browser. Check storage availability or space.');
    }
  }, [chatStore]);

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if ((event.key === CHAT_STORAGE_KEY && event.newValue !== lastStoredChats.current) || event.key === null) {
        storageBlocked.current = true;
        setChatStorageError('Chats changed in another tab. Reload this tab; changes here are not being saved.');
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  // Persist state changes
  useEffect(() => {
    savePersistedState({
      isExpanded: state.isExpanded,
      activeTab: activeChat.activeTab,
    });
  }, [state.isExpanded, activeChat.activeTab]);

  // Refresh documents list
  const refreshDocuments = useCallback(async () => {
    try {
      const response = await copilotService.listDocuments();

      // Convert API response to frontend format
      const docs: CopilotDocument[] = response.documents.map((d: ApiDocument) => ({
        id: d.id,
        title: d.title,
        sourceType: d.source_type as SourceType,
        sourceUrl: d.source_url,
        contentHash: d.content_hash,
        fileName: d.file_name,
        fileSize: d.file_size,
        mimeType: d.mime_type,
        category: d.category,
        description: d.description,
        createdAt: d.created_at as string,
        updatedAt: d.updated_at as string,
      }));

      setState(prev => ({ ...prev, documents: docs }));
    } catch (error) {
      console.error('Failed to refresh documents:', error);
    }
  }, []);

  // Load documents on mount
  useEffect(() => {
    if (copilotEnabled) {
      refreshDocuments();
    }
  }, [copilotEnabled, refreshDocuments]);

  // Toggle sidebar expansion
  const toggle = useCallback(() => {
    setState(prev => ({ ...prev, isExpanded: !prev.isExpanded }));
  }, []);

  // Expand sidebar
  const expand = useCallback(() => {
    setState(prev => ({ ...prev, isExpanded: true }));
  }, []);

  // Collapse sidebar
  const collapse = useCallback(() => {
    setState(prev => ({ ...prev, isExpanded: false }));
  }, []);

  const updateChat = useCallback((id: string, update: (chat: ChatSession) => ChatSession) => {
    setChatStore(prev => ({ ...prev, chats: prev.chats.map(chat => chat.id === id ? update(chat) : chat) }));
  }, []);

  const newChat = useCallback(() => {
    if (state.isLoading || state.isPreparingChat) return;
    const chat = newChatSession();
    setChatStore(prev => ({ ...prev, activeChatId: chat.id, chats: [chat, ...prev.chats] }));
  }, [state.isLoading, state.isPreparingChat]);

  const selectChat = useCallback((id: string) => {
    if (state.isLoading || state.isPreparingChat) return;
    setChatStore(prev => prev.chats.some(chat => chat.id === id) ? { ...prev, activeChatId: id } : prev);
  }, [state.isLoading, state.isPreparingChat]);

  const renameChat = useCallback((id: string, title: string) => {
    const trimmed = title.trim();
    if (!trimmed) throw new Error('Chat title cannot be empty.');
    updateChat(id, chat => ({ ...chat, title: trimmed, titleEdited: true }));
  }, [updateChat]);

  const deleteChat = useCallback((id: string) => {
    if (state.isLoading || state.isPreparingChat) return;
    const replacement = newChatSession();
    setChatStore(prev => {
      const chats = prev.chats.filter(chat => chat.id !== id);
      if (!chats.length) return { ...prev, activeChatId: replacement.id, chats: [replacement] };
      return { ...prev, chats, activeChatId: prev.activeChatId === id ? chats[0].id : prev.activeChatId };
    });
  }, [state.isLoading, state.isPreparingChat]);

  const setActiveTab = useCallback((tab: CopilotTab) => {
    updateChat(chatStore.activeChatId, chat => ({ ...chat, activeTab: tab }));
  }, [chatStore.activeChatId, updateChat]);

  const setChatDraft = useCallback((draft: string) => {
    updateChat(chatStore.activeChatId, chat => ({ ...chat, chatDraft: draft }));
  }, [chatStore.activeChatId, updateChat]);

  const setPreparingChat = useCallback((preparing: boolean) => {
    setState(prev => ({ ...prev, isPreparingChat: preparing }));
  }, []);

  const removeChatContext = useCallback(() => {
    updateChat(chatStore.activeChatId, chat => ({ ...chat, attachedContext: null }));
  }, [chatStore.activeChatId, updateChat]);

  // Send a chat message
  const sendMessageForChat = useCallback(async (targetChat: ChatSession, message: string, confirmSpend: boolean, hactu8Context?: string, contextLabel?: string) => {
    if (!enabledRef.current) return;
    const chatId = targetChat.id;
    const tab = targetChat.activeTab;
    const themeChange = parseThemeChangeRequest(message);
    if (themeChange) {
      const timestamp = new Date();
      const userMessage: ChatMessage = {
        id: generateMessageId(),
        role: 'user',
        content: message,
        timestamp,
      };
      const assistantMessage: ChatMessage = {
        id: generateMessageId(),
        role: 'assistant',
        content: `Done — the theme is now ${themeChange.label}.`,
        timestamp,
      };
      setTheme(themeChange.theme);
      updateChat(chatId, chat => ({
        ...chat,
        title: !chat.titleEdited && Object.values(chat.chatHistory).every(items => !items.some(item => item.role === 'user'))
          ? message.replace(/\s+/g, ' ').trim().slice(0, 60) : chat.title,
        chatHistory: {
          ...chat.chatHistory,
          [tab]: [...chat.chatHistory[tab], userMessage, assistantMessage],
        },
      }));
      return;
    }

    const history = targetChat.chatHistory[tab];
    const conversationHistory = history.flatMap((entry, index) => {
      if (entry.isError || (entry.role === 'user' && history[index + 1]?.isError)) return [];
      return [{ role: entry.role, content: entry.content.slice(0, 12000) }];
    }).slice(-10);

    // Add user message to history
    const userMessage: ChatMessage = {
      id: generateMessageId(),
      role: 'user',
      content: message,
      contextLabel,
      requestContext: hactu8Context,
      timestamp: new Date(),
    };

    setState(prev => ({ ...prev, isLoading: true, error: null }));
    updateChat(chatId, chat => ({
      ...chat,
      title: !chat.titleEdited && Object.values(chat.chatHistory).every(items => !items.some(item => item.role === 'user'))
        ? message.replace(/\s+/g, ' ').trim().slice(0, 60) : chat.title,
      chatHistory: { ...chat.chatHistory, [tab]: [...chat.chatHistory[tab], userMessage] },
    }));

    try {
      // Get document IDs for context if in assist mode
      const contextDocumentIds = tab === 'assist'
        ? state.documents.filter(d => d.sourceType === 'user_upload').map(d => d.id)
        : undefined;

      // Send message to API
      const response = await copilotService.sendMessage(
        message, tab, confirmSpend, contextDocumentIds, conversationHistory, hactu8Context,
      );

      // Add assistant response to history
      const assistantMessage: ChatMessage = {
        id: generateMessageId(),
        role: 'assistant',
        content: response.reply,
        sources: response.sources,
        timestamp: new Date(),
      };

      setState(prev => ({ ...prev, isLoading: false }));
      updateChat(chatId, chat => ({
        ...chat, chatHistory: { ...chat.chatHistory, [tab]: [...chat.chatHistory[tab], assistantMessage] },
      }));
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'An error occurred';

      // Add error message
      const errorResponse: ChatMessage = {
        id: generateMessageId(),
        role: 'assistant',
        content: `Sorry, I encountered an error: ${errorMessage}`,
        isError: true,
        timestamp: new Date(),
      };

      setState(prev => ({ ...prev, isLoading: false, error: errorMessage }));
      updateChat(chatId, chat => ({
        ...chat, chatHistory: { ...chat.chatHistory, [tab]: [...chat.chatHistory[tab], errorResponse] },
      }));
    }
  }, [setTheme, state.documents, updateChat]);

  const sendMessage = useCallback((message: string, confirmSpend: boolean, hactu8Context?: string, contextLabel?: string) => (
    sendMessageForChat(activeChat, message, confirmSpend, hactu8Context, contextLabel)
  ), [activeChat, sendMessageForChat]);

  const editMessage = useCallback(async (id: string, content: string) => {
    if (state.isLoading || state.isPreparingChat) return;
    const trimmed = content.trim();
    if (!trimmed) throw new Error('Prompt cannot be empty.');
    if (trimmed.length > 12000) throw new Error('Prompt cannot exceed 12,000 characters.');
    const tab = activeChat.activeTab;
    const split = splitForEdit(activeChat.chatHistory[tab], id);
    if (!split) throw new Error('This prompt is no longer available to edit.');

    const branch = {
      ...newChatSession(tab),
      title: `${activeChat.title.slice(0, 52)} (edited)`,
      titleEdited: true,
      attachedContext: activeChat.attachedContext,
      chatHistory: { ...activeChat.chatHistory, [tab]: split.remaining },
    };
    setChatStore(prev => ({ ...prev, activeChatId: branch.id, chats: [branch, ...prev.chats] }));
    setState(prev => ({ ...prev, isExpanded: true }));
    await sendMessageForChat(
      branch,
      trimmed,
      true,
      split.prompt.requestContext ?? (split.prompt.contextLabel ? activeChat.attachedContext?.content : undefined),
      split.prompt.contextLabel,
    );
  }, [activeChat, state.isLoading, state.isPreparingChat, sendMessageForChat]);

  const regenerate = useCallback(async (confirmSpend: boolean) => {
    if (state.isLoading || state.isPreparingChat) return;
    const tab = activeChat.activeTab;
    const split = splitForRegenerate(activeChat.chatHistory[tab]);
    if (!split) return;
    const trimmed: ChatSession = { ...activeChat, chatHistory: { ...activeChat.chatHistory, [tab]: split.remaining } };
    updateChat(activeChat.id, () => trimmed);
    const context = split.prompt.requestContext ?? (split.prompt.contextLabel ? activeChat.attachedContext?.content : undefined);
    await sendMessageForChat(trimmed, split.prompt.content, confirmSpend, context, split.prompt.contextLabel);
  }, [activeChat, state.isLoading, state.isPreparingChat, sendMessageForChat, updateChat]);

  const setMessageFeedback = useCallback((id: string, feedback: 'up' | 'down' | undefined) => {
    updateChat(chatStore.activeChatId, chat => {
      const tab = chat.activeTab;
      return {
        ...chat,
        chatHistory: { ...chat.chatHistory, [tab]: chat.chatHistory[tab].map(m => (m.id === id ? { ...m, feedback } : m)) },
      };
    });
  }, [chatStore.activeChatId, updateChat]);

  const startChatWithContext = useCallback((title: string, message: string, context: ChatContext) => {
    if (!enabledRef.current) throw new Error('Enable the assistant in Settings.');
    if (state.isLoading || state.isPreparingChat) throw new Error('Wait for the current assistant request to finish.');
    if (context.content.length > MAX_HACTU8_CONTEXT_CHARS) {
      throw new Error('This run summary is too large to send to the assistant.');
    }
    if (!confirmAssistantSpend()) return;
    const chat: ChatSession = {
      ...newChatSession(), title, titleEdited: true, attachedContext: context,
    };
    setChatStore(prev => ({ ...prev, activeChatId: chat.id, chats: [chat, ...prev.chats] }));
    setState(prev => ({ ...prev, isExpanded: true }));
    void sendMessageForChat(chat, message, true, context.content, context.label);
  }, [state.isLoading, state.isPreparingChat, sendMessageForChat]);

  // Clear chat history for a tab
  const clearChat = useCallback((tab?: CopilotTab) => {
    updateChat(chatStore.activeChatId, chat => {
      if (tab) {
        return {
          ...chat,
          chatHistory: {
            ...chat.chatHistory,
            [tab]: [],
          },
        };
      }
      return {
        ...chat,
        chatHistory: { chat: [], assist: [], owasp: [], project: [] },
      };
    });
  }, [chatStore.activeChatId, updateChat]);

  // Upload a document
  const uploadDocument = useCallback(async (file: File, title?: string): Promise<CopilotDocument> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const response = await copilotService.uploadDocument(file, title);

      // Convert API response to frontend format (handle both snake_case and camelCase)
      const apiDoc = response.document as ApiDocument;
      const doc: CopilotDocument = {
        id: apiDoc.id,
        title: apiDoc.title,
        sourceType: (apiDoc.source_type || apiDoc.sourceType) as CopilotDocument['sourceType'],
        sourceUrl: apiDoc.source_url || apiDoc.sourceUrl,
        contentHash: apiDoc.content_hash || apiDoc.contentHash,
        fileName: apiDoc.file_name || apiDoc.fileName,
        fileSize: apiDoc.file_size || apiDoc.fileSize,
        mimeType: apiDoc.mime_type || apiDoc.mimeType,
        category: apiDoc.category,
        description: apiDoc.description,
        createdAt: (apiDoc.created_at || apiDoc.createdAt) as string,
        updatedAt: (apiDoc.updated_at || apiDoc.updatedAt) as string,
      };

      setState(prev => ({
        ...prev,
        isLoading: false,
        documents: [...prev.documents, doc],
      }));

      return doc;
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'Upload failed';
      setState(prev => ({ ...prev, isLoading: false, error: errorMessage }));
      throw error;
    }
  }, []);

  // Add document from URL
  const addDocumentUrl = useCallback(async (url: string, title?: string): Promise<CopilotDocument> => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      const rawDoc = await copilotService.addDocumentUrl(url, title);

      // Convert API response to frontend format (handle both snake_case and camelCase)
      const apiDoc: ApiDocument = rawDoc;
      const doc: CopilotDocument = {
        id: apiDoc.id,
        title: apiDoc.title,
        sourceType: (apiDoc.source_type || apiDoc.sourceType) as CopilotDocument['sourceType'],
        sourceUrl: apiDoc.source_url || apiDoc.sourceUrl,
        contentHash: apiDoc.content_hash || apiDoc.contentHash,
        fileName: apiDoc.file_name || apiDoc.fileName,
        fileSize: apiDoc.file_size || apiDoc.fileSize,
        mimeType: apiDoc.mime_type || apiDoc.mimeType,
        category: apiDoc.category,
        description: apiDoc.description,
        createdAt: (apiDoc.created_at || apiDoc.createdAt) as string,
        updatedAt: (apiDoc.updated_at || apiDoc.updatedAt) as string,
      };

      setState(prev => ({
        ...prev,
        isLoading: false,
        documents: [...prev.documents, doc],
      }));

      return doc;
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'Failed to add URL';
      setState(prev => ({ ...prev, isLoading: false, error: errorMessage }));
      throw error;
    }
  }, []);

  // Remove a document
  const removeDocument = useCallback(async (id: string) => {
    setState(prev => ({ ...prev, isLoading: true, error: null }));

    try {
      await copilotService.deleteDocument(id);

      setState(prev => ({
        ...prev,
        isLoading: false,
        documents: prev.documents.filter(d => d.id !== id),
      }));
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'Failed to remove document';
      setState(prev => ({ ...prev, isLoading: false, error: errorMessage }));
      throw error;
    }
  }, []);

  // Sync OWASP documents
  const syncOwaspDocs = useCallback(async () => {
    setState(prev => ({ ...prev, isSyncing: true, error: null }));

    try {
      await copilotService.syncOwaspDocuments();
      await refreshDocuments();

      setState(prev => ({ ...prev, isSyncing: false }));
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : 'Sync failed';
      setState(prev => ({ ...prev, isSyncing: false, error: errorMessage }));
      throw error;
    }
  }, [refreshDocuments]);

  // Context value
  const value: CopilotContextValue = {
    ...state,
    activeTab: activeChat.activeTab,
    chatDraft: activeChat.chatDraft,
    attachedContext: activeChat.attachedContext,
    chatHistory: activeChat.chatHistory,
    chats: chatStore.chats,
    activeChatId: chatStore.activeChatId,
    chatStorageError,
    toggle,
    expand,
    collapse,
    setActiveTab,
    newChat,
    selectChat,
    renameChat,
    deleteChat,
    setChatDraft,
    startChatWithContext,
    setPreparingChat,
    removeChatContext,
    sendMessage,
    editMessage,
    regenerate,
    setMessageFeedback,
    clearChat,
    uploadDocument,
    addDocumentUrl,
    removeDocument,
    syncOwaspDocs,
    refreshDocuments,
  };

  return (
    <CopilotContext.Provider value={value}>
      {children}
    </CopilotContext.Provider>
  );
};
