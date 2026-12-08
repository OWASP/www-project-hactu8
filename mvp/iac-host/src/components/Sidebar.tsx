import { NavLink } from 'react-router-dom';
import { CollapseButton, PanelToolbar } from './PanelToolbar';
import { NAVIGATION_ITEMS } from '../navigation';
import type { NavigationPath } from '../navigation';

export default function Sidebar({ collapsed, onToggle, hidden, onRestore }: {
  collapsed: boolean; onToggle: () => void; hidden: NavigationPath[]; onRestore: () => void;
}) {
  return (
    <aside className={`mvp-sidebar${collapsed ? ' mvp-sidebar--collapsed' : ''}`}>
      <PanelToolbar label="NAVIGATION" collapsed={collapsed} className="mvp-sidebar__heading">
        <CollapseButton collapsed={collapsed} side="left" name="navigation" onToggle={onToggle} />
      </PanelToolbar>
      <nav className="mvp-nav" aria-label="Main navigation">
        {NAVIGATION_ITEMS.filter(([path]) => !hidden.includes(path)).map(([path, label, icon]) => (
          <NavLink
            key={path}
            to={path}
            aria-label={label}
            title={label}
            className={({ isActive }) => `mvp-nav__link${isActive ? ' active' : ''}`}
          >
            <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d={icon} />
            </svg>
            {!collapsed && <span>{label}</span>}
          </NavLink>
        ))}
        {hidden.includes('/settings') && <button type="button" className="mvp-nav__link mvp-nav__restore"
          onClick={onRestore} aria-label="Show all navigation links" title="Show all navigation links">
          <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M3 12a9 9 0 1 0 3-6.7L3 8 M3 3v5h5" />
          </svg>
          {!collapsed && <span>Show all links</span>}
        </button>}
      </nav>
    </aside>
  );
}

