import { createContext, useContext } from 'react';

import type { AppTheme } from '../themes';

export type { AppTheme };

export interface ThemeContextValue {
  theme: AppTheme;
  setTheme: (t: AppTheme) => void;
}

export const ThemeContext = createContext<ThemeContextValue>({
  theme: 'system',
  setTheme: () => {},
});

export const useTheme = () => useContext(ThemeContext);
