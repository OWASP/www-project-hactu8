import React, { useEffect, useState } from 'react';
import { ThemeContext } from './ThemeContext';
import type { AppTheme } from './ThemeContext';
import { parseTheme, themeAttribute } from '../themes';

const THEME_KEY = 'iac-theme';

function storedTheme(): AppTheme {
  try {
    return parseTheme(localStorage.getItem(THEME_KEY));
  } catch {
    return parseTheme(null);
  }
}

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [theme, setThemeState] = useState<AppTheme>(storedTheme);

  useEffect(() => {
    const attribute = themeAttribute(theme);
    if (attribute) document.documentElement.setAttribute('data-theme', attribute);
    else document.documentElement.removeAttribute('data-theme');
  }, [theme]);

  const setTheme = (t: AppTheme) => {
    try {
      localStorage.setItem(THEME_KEY, t);
    } catch {
      // The choice still applies for this session when storage is unavailable.
    }
    setThemeState(t);
  };

  return (
    <ThemeContext.Provider value={{ theme, setTheme }}>
      {children}
    </ThemeContext.Provider>
  );
};
