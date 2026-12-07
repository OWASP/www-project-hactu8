import { NavLink } from 'react-router-dom';

const items = [
  ['/learn', 'Learn', 'M4 5h6a3 3 0 0 1 3 3v12a3 3 0 0 0-3-3H4z M20 5h-4a3 3 0 0 0-3 3v12a3 3 0 0 1 3-3h4z'],
  ['/run', 'Run', 'M7 4v16l13-8z'],
  ['/results', 'Results', 'M4 20V10h4v10z M10 20V4h4v16z M16 20v-7h4v7z'],
  ['/reports', 'Reports', 'M5 3h10l4 4v14H5z M14 3v5h5 M8 12h8 M8 16h8'],
  ['/registry', 'Registry', 'M4 5h16v14H4z M4 9h16 M8 13h8 M8 16h6'],
  ['/settings', 'Settings', 'M4 7h16 M4 17h16 M8 4v6 M16 14v6'],
];

export default function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  return (
    <aside className={`mvp-sidebar${collapsed ? ' mvp-sidebar--collapsed' : ''}`}>
      <div className="mvp-sidebar__heading">
        {!collapsed && <div className="mvp-sidebar__label">NAVIGATION</div>}
        <button type="button" className="layout-button" onClick={onToggle} aria-expanded={!collapsed}
          aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
          title={collapsed ? 'Expand navigation' : 'Collapse navigation'}>{collapsed ? '›' : '‹'}</button>
      </div>
      <nav className="mvp-nav" aria-label="Main navigation">
        {items.map(([path, label, icon]) => (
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
      </nav>
    </aside>
  );
}

