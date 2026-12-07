export type LayoutPreferences = { navigation: boolean; learning: boolean; results: boolean };
export type Panel = keyof LayoutPreferences;
export type LayoutState = { panels: LayoutPreferences; focus: boolean };

export const defaultLayout: LayoutPreferences = { navigation: false, learning: false, results: false };

export function parseLayoutPreferences(raw: string | null): LayoutPreferences {
  const saved: unknown = JSON.parse(raw || '{}');
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) {
    throw new Error('Invalid layout preferences');
  }
  return {
    navigation: 'navigation' in saved && saved.navigation === true,
    learning: 'learning' in saved && saved.learning === true,
    results: 'results' in saved && saved.results === true,
  };
}

export function togglePanel(state: LayoutState, panel: Panel): LayoutState {
  return {
    focus: false,
    panels: { ...state.panels, [panel]: state.focus ? false : !state.panels[panel] },
  };
}

export function toggleFocus(state: LayoutState): LayoutState {
  return { ...state, focus: !state.focus };
}
