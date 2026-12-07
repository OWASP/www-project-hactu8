/**
 * Main CopilotSidebar component - the right-side panel for IAC Copilot.
 */

import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useCopilot } from '../../contexts/CopilotContext';
import { useFeatureFlags } from '../../contexts/FeatureFlagContext';
import { useModelProvider } from '../../contexts/ModelProviderContext';
import CopilotHeader from './CopilotHeader';
import CopilotTabs from './CopilotTabs';
import CopilotChat from './CopilotChat';
import AssistPanel from './panels/AssistPanel';
import OwaspDocsPanel from './panels/OwaspDocsPanel';
import ProjectDocsPanel from './panels/ProjectDocsPanel';
import './CopilotSidebar.css';

const MIN_SIDEBAR_WIDTH = 300;
const MAX_SIDEBAR_WIDTH = 720;
const DEFAULT_SIDEBAR_WIDTH = 400;
const SIDEBAR_WIDTH_KEY = 'iac-copilot-width';

function getAvailableWidth() {
  const reservedWidth = window.innerWidth <= 900 ? 380 : 450;
  return Math.max(
    MIN_SIDEBAR_WIDTH,
    Math.min(MAX_SIDEBAR_WIDTH, window.innerWidth - reservedWidth),
  );
}

function loadSidebarWidth() {
  const storedWidth = Number(localStorage.getItem(SIDEBAR_WIDTH_KEY));
  return Math.min(
    Number.isFinite(storedWidth) && storedWidth > 0 ? storedWidth : DEFAULT_SIDEBAR_WIDTH,
    getAvailableWidth(),
  );
}

const CopilotSidebar: React.FC = () => {
  const { flags } = useFeatureFlags();
  const { isExpanded, activeTab, toggle } = useCopilot();
  const { config } = useModelProvider();
  const isProviderConfigured = Boolean(config?.model);
  const [isMaximized, setIsMaximized] = useState(false);
  const [sidebarWidth, setSidebarWidth] = useState(loadSidebarWidth);
  const [isResizing, setIsResizing] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    if (!isExpanded && isMaximized) {
      setIsMaximized(false);
    }
  }, [isExpanded, isMaximized]);

  useEffect(() => {
    if (!isMaximized) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsMaximized(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isMaximized]);

  useEffect(() => {
    const handleWindowResize = () => {
      setSidebarWidth(current => Math.min(current, getAvailableWidth()));
    };

    window.addEventListener('resize', handleWindowResize);
    return () => window.removeEventListener('resize', handleWindowResize);
  }, []);

  useEffect(() => {
    localStorage.setItem(SIDEBAR_WIDTH_KEY, String(Math.round(sidebarWidth)));
  }, [sidebarWidth]);

  const handleResizeStart = (event: React.PointerEvent<HTMLDivElement>) => {
    if (isMaximized) return;

    event.preventDefault();
    const startX = event.clientX;
    const startWidth = sidebarWidth;
    setIsResizing(true);

    const handlePointerMove = (moveEvent: PointerEvent) => {
      const width = startWidth + startX - moveEvent.clientX;
      setSidebarWidth(Math.min(getAvailableWidth(), Math.max(MIN_SIDEBAR_WIDTH, width)));
    };

    const handlePointerUp = () => {
      setIsResizing(false);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerup', handlePointerUp);
    };

    window.addEventListener('pointermove', handlePointerMove);
    window.addEventListener('pointerup', handlePointerUp);
  };

  const handleToggleMaximize = () => {
    setIsMaximized(prev => !prev);
  };

  const handleMaximizedKeyDown = (event: React.KeyboardEvent<HTMLElement>) => {
    if (!isMaximized || event.key !== 'Tab') return;
    const controls = Array.from(event.currentTarget.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    )).filter(control => control.getClientRects().length > 0);
    if (!controls.length) return;
    const first = controls[0];
    const last = controls[controls.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  const handleCollapse = () => {
    setIsMaximized(false);
    toggle();
  };

  const handleOpenModelProvider = (event: React.MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    localStorage.setItem('iac-settings-section', 'modelProvider');
    navigate('/settings');
  };

  // Don't render if copilot is disabled
  if (!flags.copilot?.enabled) {
    return null;
  }

  // Render collapsed state
  if (!isExpanded) {
    return (
      <aside className="copilot-sidebar collapsed">
        <button
          className="copilot-collapsed-toggle"
          onClick={toggle}
          title="Expand Assistant"
        >
          <svg className="copilot-collapsed-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
          <span className="copilot-collapsed-label">Assistant</span>
        </button>
      </aside>
    );
  }

  // Render the appropriate panel based on active tab
  const renderPanel = () => {
    switch (activeTab) {
      case 'chat':
        return null;
      case 'assist':
        return flags.copilot?.assistMode !== false && <AssistPanel />;
      case 'owasp':
        return flags.copilot?.owaspDocs !== false && <OwaspDocsPanel />;
      case 'project':
        return flags.copilot?.projectDocs !== false && <ProjectDocsPanel />;
      default:
        return null;
    }
  };

  return (
    <>
      {isMaximized && (
        <div
          className="copilot-overlay"
          onClick={handleToggleMaximize}
          aria-hidden="true"
        />
      )}
      <aside
        className={`copilot-sidebar expanded${isMaximized ? ' maximized' : ''}${isResizing ? ' resizing' : ''}`}
        style={{ '--copilot-sidebar-width': `${sidebarWidth}px` } as React.CSSProperties}
        role={isMaximized ? 'dialog' : undefined}
        aria-modal={isMaximized || undefined}
        aria-label={isMaximized ? 'Assistant' : undefined}
        onKeyDown={handleMaximizedKeyDown}
      >
        {!isMaximized && (
          <div
            className="copilot-resize-handle"
            role="separator"
            aria-label="Resize Assistant"
            aria-orientation="vertical"
            aria-valuemin={MIN_SIDEBAR_WIDTH}
            aria-valuemax={getAvailableWidth()}
            aria-valuenow={Math.round(sidebarWidth)}
            onPointerDown={handleResizeStart}
          />
        )}
        <CopilotHeader
          isMaximized={isMaximized}
          onToggleMaximize={handleToggleMaximize}
          onCollapse={handleCollapse}
        />
        {!isProviderConfigured && (
          <div className="copilot-provider-banner" role="status">
            <div className="copilot-provider-banner-title">Model provider not configured</div>
            <div className="copilot-provider-banner-text">
              Select a provider and model in Settings to enable responses.
            </div>
            <a
              className="copilot-provider-banner-link"
              href="/settings"
              onClick={handleOpenModelProvider}
            >
              Open Settings
            </a>
          </div>
        )}
        <CopilotTabs />
        {activeTab !== 'chat' && (
          <div className="copilot-panel-content">{renderPanel()}</div>
        )}
        <CopilotChat />
      </aside>
    </>
  );
};

export default CopilotSidebar;
