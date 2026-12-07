import { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';

import Header from './components/Header';
import Sidebar from './components/Sidebar';
import CopilotSidebar from './components/CopilotSidebar/CopilotSidebar';
import { CopilotProvider } from './contexts/CopilotProvider';
import { FeatureFlagProvider } from './contexts/FeatureFlagProvider';
import { ModelProviderProvider } from './contexts/ModelProviderProvider';
import { RegistryProvider } from './contexts/RegistryProvider';
import Learn from './pages/Learn';
import Run from './pages/Console';
import Results from './pages/AssuranceResults';
import Reports from './pages/Reports';
import Registry from './pages/Registry';
import Settings from './pages/Settings';
import { defaultLayout, parseLayoutPreferences, toggleFocus, togglePanel } from './layout';
import type { LayoutState, Panel } from './layout';

const layoutKey = 'hactu8-layout';

function loadLayout(): LayoutState {
    try {
        return { focus: false, panels: parseLayoutPreferences(localStorage.getItem(layoutKey)) };
    } catch (error) {
        console.error('Unable to load layout preferences:', error);
        return { focus: false, panels: defaultLayout };
    }
}

function AppLayout() {
    const [layoutState, setLayoutState] = useState(loadLayout);
    const { panels: layout, focus } = layoutState;

    useEffect(() => {
        try {
            localStorage.setItem(layoutKey, JSON.stringify(layout));
        } catch (error) {
            console.error('Unable to save layout preferences:', error);
        }
    }, [layout]);

    const changePanel = (panel: Panel) => setLayoutState(current => togglePanel(current, panel));
    const controls = { focus, onToggleFocus: () => setLayoutState(toggleFocus) };

    return (
        <div className="app-shell">
            <Header compact={focus} />
            <div className={`app-body${focus ? ' focus-mode' : ''}`}>
                <Sidebar collapsed={focus || layout.navigation} onToggle={() => changePanel('navigation')} />
                <div className="app-content">
                    <main className="app-main">
                        <Routes>
                            <Route path="/" element={<Navigate to="/learn" replace />} />
                            <Route path="/learn" element={<Learn collapsed={focus || layout.learning}
                                onToggle={() => changePanel('learning')} controls={controls} />} />
                            <Route path="/run" element={<Run controls={controls} />} />
                            <Route path="/results" element={<Results collapsed={focus || layout.results}
                                onToggle={() => changePanel('results')}
                                onShowAssistant={() => setLayoutState(current => ({ ...current, focus: false }))}
                                controls={controls} />} />
                            <Route path="/reports" element={<Reports controls={controls} />} />
                            <Route path="/registry" element={<Registry controls={controls} />} />
                            <Route path="/settings" element={<Settings controls={controls} />} />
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
    );
}
