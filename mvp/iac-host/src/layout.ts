export type LayoutPreferences = { navigation: boolean; learning: boolean; results: boolean };
export type Panel = keyof LayoutPreferences;
// While focused, `panels` is what is shown and `saved` is what to restore on exit.
export type LayoutState = { panels: LayoutPreferences; focus: boolean; saved?: LayoutPreferences };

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
  return { ...state, panels: { ...state.panels, [panel]: !state.panels[panel] } };
}

export function toggleFocus(state: LayoutState): LayoutState {
  if (state.focus) return { focus: false, panels: state.saved ?? state.panels };
  return { focus: true, saved: state.panels, panels: { navigation: true, learning: true, results: true } };
}

export function persistedPreferences(state: LayoutState): LayoutPreferences {
  return state.focus ? state.saved ?? state.panels : state.panels;
}
