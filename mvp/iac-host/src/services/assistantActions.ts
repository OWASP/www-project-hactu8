import { THEMES } from '../themes';
import type { AppTheme } from '../themes';

export interface ThemeChangeRequest {
  theme: AppTheme;
  label: string;
}

const themePattern = THEMES
  .map(theme => theme.label)
  .sort((left, right) => right.length - left.length)
  .map(label => label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  .join('|');

const requestPatterns = [
  new RegExp(
    `^(?:(?:please|can you|could you|would you)\\s+)?(?:change|set|switch|use|apply)\\s+(?:the\\s+)?(?:(?:app|application)\\s+)?(?:theme|appearance)\\s+(?:to\\s+)?(${themePattern})[.!?]*$`,
    'i',
  ),
  new RegExp(
    `^(?:(?:please|can you|could you|would you)\\s+)?(?:switch|change|set|use|apply)\\s+to\\s+(${themePattern})(?:\\s+theme)?[.!?]*$`,
    'i',
  ),
];

export function parseThemeChangeRequest(message: string): ThemeChangeRequest | null {
  for (const pattern of requestPatterns) {
    const match = pattern.exec(message.trim());
    if (!match) continue;

    const theme = THEMES.find(item => item.label.toLowerCase() === match[1].toLowerCase());
    if (theme) return { theme: theme.id, label: theme.label };
  }
  return null;
}
