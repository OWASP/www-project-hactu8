import { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';

import Header from './components/Header';
import Sidebar from './components/Sidebar';
import CopilotSidebar from './components/CopilotSidebar/CopilotSidebar';
import { CopilotProvider } from './contexts/CopilotProvider';
import { FeatureFlagProvider } from './contexts/FeatureFlagProvider';
import { ModelProviderProvider } from './contexts/ModelProviderProvider';
import { ThemeProvider } from './contexts/ThemeProvider';
import { RegistryProvider } from './contexts/RegistryProvider';
import Learn from './pages/Learn';
import Run from './pages/Console';
import Results from './pages/AssuranceResults';
import Reports from './pages/Reports';
import Registry from './pages/Registry';
import Settings from './pages/Settings';
import { defaultLayout, parseLayoutPreferences, persistedPreferences, toggleFocus, togglePanel } from './layout';
import type { LayoutState, Panel } from './layout';
import { parseHiddenNavigation } from './navigation';
import type { NavigationPath } from './navigation';

const layoutKey = 'hactu8-layout';
const navigationKey = 'hactu8-hidden-navigation';

function loadLayout(): LayoutState {
    try {
        return { focus: false, panels: parseLayoutPreferences(localStorage.getItem(layoutKey)) };
    } catch (error) {
        console.error('Unable to load layout preferences:', error);
        return { focus: false, panels: defaultLayout };
    }
}

function loadHiddenNavigation(): NavigationPath[] {
    try {
        return parseHiddenNavigation(localStorage.getItem(navigationKey));
    } catch (error) {
        console.error('Unable to load navigation preferences:', error);
        return [];
    }
}

function AppLayout() {
    const [layoutState, setLayoutState] = useState(loadLayout);
    const [hiddenNavigation, setHiddenNavigation] = useState(loadHiddenNavigation);
    const [navigationError, setNavigationError] = useState('');
    const { panels: layout, focus } = layoutState;
    const savedJson = JSON.stringify(persistedPreferences(layoutState));

    useEffect(() => {
        try {
            localStorage.setItem(layoutKey, savedJson);
        } catch (error) {
            console.error('Unable to save layout preferences:', error);
        }
    }, [savedJson]);

    useEffect(() => {
        try {
            localStorage.setItem(navigationKey, JSON.stringify(hiddenNavigation));
            setNavigationError('');
        } catch (error) {
            console.error('Unable to save navigation preferences:', error);
            setNavigationError('Navigation preferences could not be saved in this browser.');
        }
    }, [hiddenNavigation]);

    const changePanel = (panel: Panel) => setLayoutState(current => togglePanel(current, panel));
    const changeNavigation = (path: NavigationPath, visible: boolean) => setHiddenNavigation(current =>
        visible ? current.filter(item => item !== path) : current.includes(path) ? current : [...current, path]);
    const controls = { focus, onToggleFocus: () => setLayoutState(toggleFocus) };

    return (
        <div className="app-shell">
            <Header compact={focus} onToggle={controls.onToggleFocus} />
            <div className={`app-body${focus ? ' focus-mode' : ''}`}>
                <Sidebar collapsed={layout.navigation} onToggle={() => changePanel('navigation')}
                    hidden={hiddenNavigation} onRestore={() => setHiddenNavigation([])} />
                <div className="app-content">
                    <main className="app-main">
                        <Routes>
                            <Route path="/" element={<Navigate to="/learn" replace />} />
                            <Route path="/learn" element={<Learn collapsed={layout.learning}
                                onToggle={() => changePanel('learning')} controls={controls} />} />
                            <Route path="/run" element={<Run controls={controls} />} />
                            <Route path="/results" element={<Results collapsed={layout.results}
                                onToggle={() => changePanel('results')}
                                controls={controls} />} />
                            <Route path="/reports" element={<Reports controls={controls} />} />
                            <Route path="/registry" element={<Registry controls={controls} />} />
                            <Route path="/settings" element={<Settings controls={controls} hiddenNavigation={hiddenNavigation}
                                onNavigationChange={changeNavigation} navigationError={navigationError} />} />
                            <Route path="*" element={<Navigate to="/" replace />} />
                        </Routes>
                    </main>
                </div>
                <CopilotSidebar />
            </div>
        </div>
    );
}

export default function App() {
    return (
        <ThemeProvider>
        <FeatureFlagProvider>
            <ModelProviderProvider>
                <RegistryProvider>
                    <BrowserRouter>
                        <CopilotProvider>
                            <AppLayout />
                        </CopilotProvider>
                    </BrowserRouter>
                </RegistryProvider>
            </ModelProviderProvider>
        </FeatureFlagProvider>
        </ThemeProvider>
    );
}
