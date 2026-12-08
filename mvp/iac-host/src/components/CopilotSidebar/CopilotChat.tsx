/**
 * Chat interface component for the Copilot.
 */

import React, { useState, useRef, useEffect, useMemo } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import rehypeSanitize from 'rehype-sanitize';
import { Link } from 'react-router-dom';
import { useCopilot } from '../../contexts/CopilotContext';
import { hactu8Api } from '../../services/hactu8Api';
import { confirmAssistantSpend } from '../../services/assistantConsent';
import { parseThemeChangeRequest } from '../../services/assistantActions';
import { MAX_HACTU8_CONTEXT_CHARS } from '../../types/copilot';
import { canRegenerate, nextFeedback } from '../../chatActions';

const examples: Record<string, string[]> = {
  chat: [
    'How does HACTU8 compare baseline, attack, and remediation?',
    'What should I look for in my latest run?',
    'Which labs should I explore first?',
  ],
  assist: ['Summarize my uploaded document.', 'What are the main risks described in my documents?'],
  owasp: ['Explain prompt injection and its mitigations.', 'How does excessive agency affect AI applications?'],
  project: ['How does HACTU8 grade a lab?', 'How do I run a lab and view its results?'],
};

const TrashIcon = () => (
  <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <polyline points="3 6 5 6 21 6" />
    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
  </svg>
);

const icon = (children: React.ReactNode) => (
  <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">{children}</svg>
);
const CopyIcon = () => icon(<><rect x="9" y="9" width="13" height="13" rx="2" /><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" /></>);
const CheckIcon = () => icon(<polyline points="20 6 9 17 4 12" />);
const EditIcon = () => icon(<><path d="M12 20h9" /><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L8 18l-4 1 1-4Z" /></>);
const UpIcon = ({ on }: { on: boolean }) => <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill={on ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinejoin="round"><path d="M7 10v12M15 5.9 14 10h5.8a2 2 0 0 1 1.9 2.5l-2.3 8a2 2 0 0 1-1.9 1.5H7V10l4.1-7.6A2 2 0 0 1 15 4z" /></svg>;
const DownIcon = ({ on }: { on: boolean }) => <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill={on ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinejoin="round"><path d="M17 14V2M9 18.1 10 14H4.2a2 2 0 0 1-1.9-2.5l2.3-8A2 2 0 0 1 6.5 2H17v12l-4.1 7.6A2 2 0 0 1 9 20z" /></svg>;
const RetryIcon = () => icon(<><polyline points="23 4 23 10 17 10" /><path d="M20.5 15a9 9 0 1 1-2.1-9.4L23 10" /></>);

const CopilotChat: React.FC = () => {
  const { chatHistory, activeTab, isLoading, sendMessage, editMessage, regenerate, setMessageFeedback, chatDraft, setChatDraft, attachedContext, removeChatContext,
    chats, activeChatId, chatStorageError, newChat, selectChat, renameChat, deleteChat,
    isPreparingChat: contextLoading, setPreparingChat } = useCopilot();
  const [context, setContext] = useState<'none' | 'labs' | 'latest'>('none');
  const [contextError, setContextError] = useState('');
  const [editingChat, setEditingChat] = useState<{ id: string; title: string } | null>(null);
  const [renameError, setRenameError] = useState('');
  const editButtons = useRef(new Map<string, HTMLButtonElement>());
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [editingPrompt, setEditingPrompt] = useState<{ id: string; content: string } | null>(null);
  const [editingPromptError, setEditingPromptError] = useState('');
  const editingPromptRef = useRef<HTMLTextAreaElement>(null);
  const selectedContext = activeTab === 'chat' ? attachedContext : null;
  const isThemeChangeRequest = Boolean(parseThemeChangeRequest(chatDraft));
  const contextTooLarge = Boolean(
    selectedContext && selectedContext.content.length > MAX_HACTU8_CONTEXT_CHARS && !isThemeChangeRequest,
  );

  const finishEditing = () => {
    const id = editingChat?.id;
    setEditingChat(null);
    setRenameError('');
    if (id) requestAnimationFrame(() => editButtons.current.get(id)?.focus());
  };

  const saveTitle = () => {
    if (!editingChat) return;
    if (!editingChat.title.trim()) {
      setRenameError('Chat title cannot be empty.');
      return;
    }
    renameChat(editingChat.id, editingChat.title);
    finishEditing();
  };

  // Get messages for current tab
  const messages = useMemo(() => chatHistory[activeTab] || [], [chatHistory, activeTab]);
  const editingPromptId = editingPrompt?.id;

  // Scroll to bottom when messages change
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'nearest' });
  }, [messages]);

  // Focus input on tab change
  useEffect(() => {
    inputRef.current?.focus({ preventScroll: true });
  }, [activeTab, attachedContext]);

  useEffect(() => {
    setContext('none');
    setContextError('');
  }, [activeChatId]);

  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [chatDraft]);

  useEffect(() => {
    if (editingPromptId) editingPromptRef.current?.focus();
  }, [editingPromptId]);

  const copyMessage = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(current => (current === id ? null : current)), 1500);
    } catch {
      setContextError('Copy failed. Your browser blocked clipboard access.');
    }
  };

  const handleRegenerate = async () => {
    if (isLoading || contextLoading) return;
    setContextError('');
    try {
      if (!confirmAssistantSpend()) return;
    } catch (error) {
      setContextError(error instanceof Error ? error.message : 'Unable to confirm model usage.');
      return;
    }
    await regenerate(true);
  };

  const handleEditSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!editingPrompt || isLoading || contextLoading) return;
    const content = editingPrompt.content.trim();
    if (!content) {
      setEditingPromptError('Prompt cannot be empty.');
      return;
    }
    try {
      if (!confirmAssistantSpend()) return;
      setEditingPromptError('');
      setEditingPrompt(null);
      await editMessage(editingPrompt.id, content);
    } catch (error) {
      setEditingPromptError(error instanceof Error ? error.message : 'Unable to edit prompt.');
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedInput = chatDraft.trim();
    if (!trimmedInput || isLoading || contextLoading || contextTooLarge) return;
    setContextError('');
    if (parseThemeChangeRequest(trimmedInput)) {
      setChatDraft('');
      await sendMessage(trimmedInput, true);
      return;
    }

    let hactu8Context = selectedContext?.content;
    if (activeTab === 'chat' && !selectedContext && context !== 'none') {
      setPreparingChat(true);
      try {
        if (context === 'labs') {
          const data = await hactu8Api.skills();
          hactu8Context = JSON.stringify({
            type: 'lab catalog',
            labs: data.skills.map(({ id, owasp, risk }) => ({ id, owasp, risk })),
          });
        } else {
          const data = await hactu8Api.results();
          const latest = data.results[0];
          if (!latest) throw new Error('No runs found. Run a lab first.');
          hactu8Context = JSON.stringify({
            type: 'latest run summary',
            run_id: latest.run_id,
            skill: latest.skill,
            model: latest.model,
            summary: latest.summary,
          });
        }
      } catch (error) {
        setContextError(error instanceof Error ? error.message : 'Failed to load HACTU8 context.');
        return;
      } finally {
        setPreparingChat(false);
      }
    }

    try {
      if (!confirmAssistantSpend()) return;
    } catch (error) {
      setContextError(error instanceof Error ? error.message : 'Unable to confirm model usage.');
      return;
    }

    setChatDraft('');
    await sendMessage(trimmedInput, true, hactu8Context, selectedContext?.label);
  };

  const getPlaceholder = () => {
    switch (activeTab) {
      case 'chat':
        return 'Ask about HACTU8...';
      case 'assist':
        return 'Ask about your documents...';
      case 'owasp':
        return 'Ask about OWASP AI security...';
      case 'project':
        return 'Ask about HACTU8 project...';
      default:
        return 'Type a message...';
    }
  };

  return (
    <div className="copilot-chat">
      <div className="copilot-chat-list">
        <div className="copilot-chat-list-heading">
          <strong>Chats</strong>
          <button type="button" className="copilot-icon-button" onClick={newChat}
            aria-label="New chat" title="New chat" disabled={isLoading || contextLoading}>
            <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 5v14M5 12h14" />
            </svg>
          </button>
        </div>
        <details open>
          <summary>Conversations ({chats.length})</summary>
          <ul aria-label="Conversations">
            {chats.map(chat => (
              <li key={chat.id}>
                {editingChat?.id === chat.id ? (
                  <>
                    <input className="copilot-chat-list-title" aria-label="Chat title" value={editingChat.title}
                      maxLength={60} autoFocus aria-invalid={Boolean(renameError)}
                      disabled={isLoading || contextLoading}
                      onChange={event => {
                        setEditingChat({ ...editingChat, title: event.target.value });
                        setRenameError('');
                      }}
                      onKeyDown={event => {
                        if (event.key === 'Enter') { event.preventDefault(); saveTitle(); }
                        if (event.key === 'Escape') { event.preventDefault(); finishEditing(); }
                      }} />
                    <button type="button" className="copilot-icon-button" aria-label="Save chat title"
                      title="Save chat title" onClick={saveTitle} disabled={isLoading || contextLoading}>
                      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="m5 12 4 4L19 6" />
                      </svg>
                    </button>
                    <button type="button" className="copilot-icon-button" aria-label="Cancel editing chat title"
                      title="Cancel editing" onClick={finishEditing} disabled={isLoading || contextLoading}>
                      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M6 6l12 12M18 6 6 18" />
                      </svg>
                    </button>
                  </>
                ) : (
                  <>
                    <button type="button" className={`copilot-chat-list-title${chat.id === activeChatId ? ' selected' : ''}`}
                      aria-current={chat.id === activeChatId ? 'true' : undefined}
                      title={chat.title} onClick={() => selectChat(chat.id)} disabled={isLoading || contextLoading}>
                      {chat.title}
                    </button>
                    <button type="button" className="copilot-icon-button" aria-label={`Edit chat title: ${chat.title}`}
                      title="Edit chat title" disabled={isLoading || contextLoading}
                      ref={element => { if (element) editButtons.current.set(chat.id, element); else editButtons.current.delete(chat.id); }}
                      onClick={() => { setEditingChat({ id: chat.id, title: chat.title }); setRenameError(''); }}>
                      <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L8 18l-4 1 1-4Z" />
                      </svg>
                    </button>
                    <button type="button" className="copilot-icon-button" aria-label={`Delete chat: ${chat.title}`}
                      title="Delete chat" disabled={isLoading || contextLoading}
                      onClick={() => {
                        if (window.confirm(`Delete "${chat.title}" from this browser?`)) deleteChat(chat.id);
                      }}>
                      <TrashIcon />
                    </button>
                  </>
                )}
              </li>
            ))}
          </ul>
          {renameError && <p className="copilot-context-error" role="alert">{renameError}</p>}
        </details>
        <small>Chats, drafts and attached run data are stored unencrypted in this browser.</small>
        {chatStorageError && <p className="copilot-context-error" role="alert">{chatStorageError}</p>}
      </div>
      <div className="copilot-chat-messages">
        {messages.length === 0 && (
          <div className="copilot-empty">
            <div className="copilot-empty-icon">
              {activeTab === 'chat' && 'HACTU8'}
              {activeTab === 'assist' && '📄'}
              {activeTab === 'owasp' && '🛡️'}
              {activeTab === 'project' && '📚'}
            </div>
            <p className="copilot-empty-text">
              {activeTab === 'chat' && 'Ask about HACTU8. Select context below to include your lab catalog or latest run.'}
              {activeTab === 'assist' && 'Upload documents and ask questions about them. I can help with research, summarization, and analysis.'}
              {activeTab === 'owasp' && 'Ask me about OWASP AI security guidelines, Top 10 for LLM, and best practices.'}
              {activeTab === 'project' && 'Ask me about the HACTU8 project documentation, architecture, and implementation.'}
            </p>
            <div className="copilot-examples" aria-label="Example prompts">
              {examples[activeTab].map(example => (
                <button
                  type="button"
                  key={example}
                  onClick={() => {
                    setChatDraft(example);
                    inputRef.current?.focus();
                  }}
                  disabled={isLoading || contextLoading}
                >
                  {example}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((message, index) => (
          <div
            key={message.id}
            className={`copilot-message ${message.role}`}
          >
            <div className="copilot-message-content">
              {editingPrompt?.id === message.id ? (
                <form className="copilot-prompt-editor" onSubmit={handleEditSubmit}>
                  <textarea
                    ref={editingPromptRef}
                    rows={4}
                    maxLength={12000}
                    aria-label="Edit prompt"
                    value={editingPrompt.content}
                    onChange={event => {
                      setEditingPrompt({ ...editingPrompt, content: event.target.value });
                      setEditingPromptError('');
                    }}
                    onKeyDown={event => {
                      if (event.key === 'Escape') {
                        event.preventDefault();
                        setEditingPrompt(null);
                        setEditingPromptError('');
                        inputRef.current?.focus();
                      }
                    }}
                    disabled={isLoading || contextLoading}
                  />
                  <div className="copilot-prompt-editor-actions">
                    <button type="submit" disabled={!editingPrompt.content.trim() || isLoading || contextLoading}>Save and resend</button>
                    <button type="button" onClick={() => { setEditingPrompt(null); setEditingPromptError(''); }}
                      disabled={isLoading || contextLoading}>Cancel</button>
                  </div>
                </form>
              ) : (
                <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeSanitize]}>
                  {message.content}
                </ReactMarkdown>
              )}
            </div>
            {message.contextLabel && (
              <div className="copilot-message-sources">Selected run: {message.contextLabel}</div>
            )}
            {message.sources && message.sources.length > 0 && (
              <div className="copilot-message-sources">
                <span>Sources: </span>
                {message.sources.map((source, idx) => (
                  <span key={idx} className="copilot-message-source">
                    {source.title}
                  </span>
                ))}
              </div>
            )}
            <div className="copilot-message-meta">
              <time dateTime={message.timestamp.toISOString()}>
                {message.timestamp.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}
              </time>
              {message.role === 'assistant' && !message.isError && (
                <span className="copilot-message-actions" role="group" aria-label="Response actions">
                  <button type="button" className="toolbar-btn" onClick={() => copyMessage(message.id, message.content)}
                    aria-label="Copy response" title={copiedId === message.id ? 'Copied' : 'Copy'}>
                    {copiedId === message.id ? <CheckIcon /> : <CopyIcon />}
                  </button>
                  <button type="button" className="toolbar-btn" aria-pressed={message.feedback === 'up'}
                    onClick={() => setMessageFeedback(message.id, nextFeedback(message.feedback, 'up'))}
                    aria-label="Good response" title="Good response (kept in this browser)">
                    <UpIcon on={message.feedback === 'up'} />
                  </button>
                  <button type="button" className="toolbar-btn" aria-pressed={message.feedback === 'down'}
                    onClick={() => setMessageFeedback(message.id, nextFeedback(message.feedback, 'down'))}
                    aria-label="Bad response" title="Bad response (kept in this browser)">
                    <DownIcon on={message.feedback === 'down'} />
                  </button>
                  {canRegenerate(messages, index, isLoading || contextLoading) && (
                    <button type="button" className="toolbar-btn" onClick={handleRegenerate}
                      aria-label="Regenerate response" title="Regenerate">
                      <RetryIcon />
                    </button>
                  )}
                </span>
              )}
              {message.role === 'user' && (
                <span className="copilot-message-actions" role="group" aria-label="Prompt actions">
                  <button type="button" className="toolbar-btn" onClick={() => {
                    setEditingPrompt({ id: message.id, content: message.content });
                    setEditingPromptError('');
                  }} aria-label="Edit prompt" title="Edit prompt"
                    disabled={isLoading || contextLoading || editingPrompt !== null}>
                    <EditIcon />
                  </button>
                </span>
              )}
            </div>
          </div>
        ))}

        {isLoading && (
          <div className="copilot-message assistant">
            <div className="copilot-loading">
              <div className="copilot-loading-dots">
                <span className="copilot-loading-dot" />
                <span className="copilot-loading-dot" />
                <span className="copilot-loading-dot" />
              </div>
              <span>Thinking...</span>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {activeTab === 'chat' && (
        <div className="copilot-context">
          {selectedContext ? (
            <>
              <div className="copilot-context-chip">
                <strong>Selected run: {selectedContext.label}</strong>
                <button type="button" className="copilot-icon-button" onClick={() => { removeChatContext(); setContext('none'); }}
                  aria-label="Remove selected run context" title="Remove selected run context" disabled={isLoading || contextLoading}>
                  <TrashIcon />
                </button>
              </div>
              {selectedContext.summaryOnly && (
                <span>Run details were omitted to fit the context limit; only the summary and act metrics will be sent.</span>
              )}
              {contextTooLarge && (
                <span role="alert">This run summary is too large to send. Remove it to ask without run context.</span>
              )}
              <details>
                <summary>Review run data sent to the model</summary>
                <pre className="copilot-context-preview" tabIndex={0}>{selectedContext.content}</pre>
              </details>
            </>
          ) : (
            <>
              <label htmlFor="copilot-context">Include HACTU8 context</label>
              <select
                id="copilot-context"
                value={context}
                onChange={event => setContext(event.target.value as 'none' | 'labs' | 'latest')}
                disabled={isLoading || contextLoading}
              >
                <option value="none">None</option>
                <option value="labs">Lab catalog</option>
                <option value="latest">Latest run summary</option>
              </select>
            </>
          )}
          <span>Messages, recent chat history, indexed project excerpts, and selected context are sent to your configured model.</span>
          <span><Link to="/results">Results</Link> · <Link to="/reports">Reports</Link></span>
        </div>
      )}
      {(contextError || editingPromptError) && (
        <p className="copilot-context-error" role="alert">{contextError || editingPromptError}</p>
      )}
      <form className="copilot-chat-input" onSubmit={handleSubmit}>
        <textarea
          ref={inputRef}
          rows={1}
          value={chatDraft}
          onChange={e => setChatDraft(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              e.currentTarget.form?.requestSubmit();
            }
          }}
          placeholder={getPlaceholder()}
          aria-label="Message Assistant"
          maxLength={12000}
          disabled={isLoading || contextLoading}
        />
        <button type="submit" aria-label="Send message" disabled={!chatDraft.trim() || isLoading || contextLoading || contextTooLarge}>
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <line x1="22" y1="2" x2="11" y2="13" />
            <polygon points="22 2 15 22 11 13 2 9 22 2" />
          </svg>
        </button>
      </form>
    </div>
  );
};

export default CopilotChat;
