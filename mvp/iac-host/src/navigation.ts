export const NAVIGATION_ITEMS = [
  ['/learn', 'Learn', 'M4 5h6a3 3 0 0 1 3 3v12a3 3 0 0 0-3-3H4z M20 5h-4a3 3 0 0 0-3 3v12a3 3 0 0 1 3-3h4z'],
  ['/run', 'Run', 'M7 4v16l13-8z'],
  ['/results', 'Results', 'M4 20V10h4v10z M10 20V4h4v16z M16 20v-7h4v7z'],
  ['/reports', 'Reports', 'M5 3h10l4 4v14H5z M14 3v5h5 M8 12h8 M8 16h8'],
  ['/registry', 'Registry', 'M4 5h16v14H4z M4 9h16 M8 13h8 M8 16h6'],
  ['/settings', 'Settings', 'M4 7h16 M4 17h16 M8 4v6 M16 14v6'],
] as const;

export type NavigationPath = typeof NAVIGATION_ITEMS[number][0];

export function parseHiddenNavigation(raw: string | null): NavigationPath[] {
  const saved: unknown = JSON.parse(raw || '[]');
  if (!Array.isArray(saved) || !saved.every(item => typeof item === 'string')) {
    throw new Error('Invalid navigation preferences');
  }
  return NAVIGATION_ITEMS.map(([path]) => path).filter(path => saved.includes(path));
}
