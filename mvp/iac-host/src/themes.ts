export const THEMES = [
  { id: 'system', label: 'System', description: 'Follow the operating system light or dark setting.' },
  { id: 'dark', label: 'Dark', description: 'The default slate dark theme.' },
  { id: 'light', label: 'Light', description: 'Light background with dark text.' },
  { id: 'terminal', label: 'Terminal', description: 'Monospace type on a green-accented dark background.' },
  { id: 'solarized-dark', label: 'Solarized Dark', description: 'Ethan Schoonover\'s low-glare teal and cream palette.' },
  { id: 'solarized-light', label: 'Solarized Light', description: 'The warm cream Solarized variant.' },
  { id: 'dracula', label: 'Dracula', description: 'Purple accent on a charcoal background.' },
  { id: 'nord', label: 'Nord', description: 'Cool arctic blues and greys.' },
  { id: 'gruvbox', label: 'Gruvbox', description: 'Retro warm browns with a yellow accent.' },
  { id: 'monokai', label: 'Monokai', description: 'Dark charcoal with vivid green, pink, and cyan accents.' },
  { id: 'red', label: 'Red', description: 'Dark burgundy surfaces with bright red accents.' },
  { id: 'christmas', label: 'Christmas', description: 'Evergreen, festive red, and warm gold.' },
  { id: 'hanukkah', label: 'Hanukkah', description: 'Deep blue, silver, and candlelight gold.' },
  { id: 'kwanzaa', label: 'Kwanzaa', description: 'Black, red, and green with a gold accent.' },
  { id: 'contrast', label: 'High contrast', description: 'Black and white with a yellow accent for maximum legibility.' },
] as const;

export type AppTheme = (typeof THEMES)[number]['id'];

export const DEFAULT_THEME: AppTheme = 'system';

/** Unknown or legacy stored values (such as the old "basic") fall back to the default. */
export function parseTheme(value: string | null): AppTheme {
  if (value === 'basic') return 'system';
  return THEMES.some(theme => theme.id === value) ? (value as AppTheme) : DEFAULT_THEME;
}

/** The data-theme attribute value; null leaves the OS preference in charge. */
export function themeAttribute(theme: AppTheme): string | null {
  return theme === 'system' ? null : theme;
}
