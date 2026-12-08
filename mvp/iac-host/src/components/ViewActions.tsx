import type { ReactNode } from 'react';

export interface ViewControls {
  focus: boolean;
  onToggleFocus: () => void;
}

interface AssistantAction {
  onClick: () => void;
  disabled: boolean;
  title: string;
}

export function PlayIcon() {
  return (
    <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <path d="M7 4v16l13-8z" />
    </svg>
  );
}

export default function ViewActions({ controls, children, assistant }: {
  controls: ViewControls; children?: ReactNode; assistant?: AssistantAction;
}) {
  const focusLabel = controls.focus ? 'Exit focus mode' : 'Focus mode';
  return (
    <div className="view-actions" role="group" aria-label="View actions">
      {children}
      {assistant && (
        <button type="button" className="view-action" onClick={assistant.onClick} disabled={assistant.disabled}
          aria-label="Ask Assistant" title={assistant.title} data-tooltip={assistant.title}>
          <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
        </button>
      )}
      <button type="button" className="view-action" aria-label={focusLabel} title={focusLabel} data-tooltip={focusLabel}
        aria-pressed={controls.focus} onClick={controls.onToggleFocus}>
        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          {controls.focus ? <>
            <polyline points="9 3 3 3 3 9" /><polyline points="15 21 21 21 21 15" />
            <line x1="3" y1="3" x2="10" y2="10" /><line x1="21" y1="21" x2="14" y2="14" />
          </> : <>
            <polyline points="14 3 21 3 21 10" /><polyline points="10 21 3 21 3 14" />
            <line x1="21" y1="3" x2="14" y2="10" /><line x1="3" y1="21" x2="10" y2="14" />
          </>}
        </svg>
      </button>
    </div>
  );
}
