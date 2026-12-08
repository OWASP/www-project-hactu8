export interface ActionMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  contextLabel?: string;
  feedback?: 'up' | 'down';
}

export type Feedback = 'up' | 'down';

/** Toggle: choosing the active rating again clears it. */
export function nextFeedback(current: Feedback | undefined, chosen: Feedback): Feedback | undefined {
  return current === chosen ? undefined : chosen;
}

/** The last user prompt and the history without it and the answer after it; null when there is nothing to retry. */
export function splitForRegenerate<T extends ActionMessage>(history: T[]): { remaining: T[]; prompt: T } | null {
  for (let i = history.length - 1; i >= 0; i -= 1) {
    if (history[i].role === 'user') return { remaining: history.slice(0, i), prompt: history[i] };
  }
  return null;
}

/** Split before a user prompt so an edited version can be sent in a separate chat branch. */
export function splitForEdit<T extends ActionMessage>(history: T[], messageId: string): { remaining: T[]; prompt: T } | null {
  const index = history.findIndex(message => message.id === messageId && message.role === 'user');
  return index < 0 ? null : { remaining: history.slice(0, index), prompt: history[index] };
}

/** Only the final reply can be regenerated, and never while a request runs. */
export function canRegenerate(history: ActionMessage[], index: number, busy: boolean): boolean {
  return !busy && index === history.length - 1 && history[index].role === 'assistant' && splitForRegenerate(history) !== null;
}
