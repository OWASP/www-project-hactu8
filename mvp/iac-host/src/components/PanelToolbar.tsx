import type { ButtonHTMLAttributes, ReactNode } from 'react';

/** The one toolbar row shared by every side panel: label left, actions right. */
export function PanelToolbar({ label, collapsed = false, className = '', children }: {
  label: ReactNode; collapsed?: boolean; className?: string; children?: ReactNode;
}) {
  return (
    <div className={`panel-toolbar${collapsed ? ' panel-toolbar--collapsed' : ''} ${className}`.trim()}>
      {!collapsed && <span className="panel-toolbar__label">{label}</span>}
      <div className="panel-toolbar__actions">{children}</div>
    </div>
  );
}

export function ToolbarButton({ className = '', type = 'button', ...props }: ButtonHTMLAttributes<HTMLButtonElement>) {
  return <button type={type} className={`toolbar-btn ${className}`.trim()} {...props} />;
}

/** Chevron that points to where the panel goes when it collapses. */
export function CollapseIcon({ direction }: { direction: 'left' | 'right' }) {
  return (
    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <polyline points={direction === 'left' ? '15 18 9 12 15 6' : '9 18 15 12 9 6'} />
    </svg>
  );
}

export function CollapseButton({ collapsed, side, name, onToggle }: {
  collapsed: boolean; side: 'left' | 'right'; name: string; onToggle: () => void;
}) {
  const label = `${collapsed ? 'Expand' : 'Collapse'} ${name}`;
  // A left-hand panel collapses toward the left and reopens toward the right; a right-hand one is the mirror.
  const direction = (side === 'left') === collapsed ? 'right' : 'left';
  return (
    <ToolbarButton onClick={onToggle} aria-expanded={!collapsed} aria-label={label} title={label}>
      <CollapseIcon direction={direction} />
    </ToolbarButton>
  );
}
