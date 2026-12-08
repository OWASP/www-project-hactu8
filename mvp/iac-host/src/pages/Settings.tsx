import ModelProviderSettings from '../components/Settings/ModelProviderSettings';
import { hactu8Api } from '../services/hactu8Api';
import { useFeatureFlags } from '../contexts/FeatureFlagContext';
import { useTheme } from '../contexts/ThemeContext';
import { THEMES, parseTheme } from '../themes';
import ViewActions from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';
import { NAVIGATION_ITEMS } from '../navigation';
import type { NavigationPath } from '../navigation';

export default function Settings({ controls, hiddenNavigation, onNavigationChange, navigationError }: {
  controls: ViewControls; hiddenNavigation: NavigationPath[];
  onNavigationChange: (path: NavigationPath, visible: boolean) => void; navigationError: string;
}) {
  const { flags, updateFlags } = useFeatureFlags();
  const { theme, setTheme } = useTheme();
  return (
    <section className="page">
      <div className="page-heading view-heading"><div><h1>Settings</h1><p>MVP endpoints and safety posture.</p></div>
        <ViewActions controls={controls} />
      </div>
      <article className="panel settings-list">
        <div><span>HACTU8 API</span><code>{hactu8Api.baseUrl}</code></div>
        <div><span>Lamb target</span><code>http://127.0.0.1:5500</code></div>
        <div><span>Lamb MCP</span><code>http://127.0.0.1:5500/mcp</code></div>
        <div><span>Default model</span><code>echo (offline)</code></div>
        <div><span>Default classifier</span><code>keyword (offline)</code></div>
      </article>
      <article className="panel">
        <h2>Navigation</h2>
        <p>Choose which links appear in the navigation. Pages remain accessible by their URL.</p>
        <fieldset className="navigation-settings">
          <legend>Visible navigation links</legend>
          {NAVIGATION_ITEMS.map(([path, label]) => <label key={path}>
            <input type="checkbox" checked={!hiddenNavigation.includes(path)}
              onChange={event => onNavigationChange(path, event.target.checked)} /> {label}
          </label>)}
        </fieldset>
        <p>Saved in this browser only. If Settings is hidden, use Show all links in the navigation to restore it.</p>
        {navigationError && <p className="alert error" role="alert">{navigationError}</p>}
      </article>
      <article className="panel">
        <h2>Appearance</h2>
        <div className="theme-picker" role="radiogroup" aria-label="Theme">
          {THEMES.map(item => (
            <label key={item.id} className={`theme-option${theme === item.id ? ' selected' : ''}`}>
              <input type="radio" name="theme" value={item.id} checked={theme === item.id}
                onChange={event => setTheme(parseTheme(event.target.value))} />
              <span className={`theme-swatch theme-swatch-${item.id}`} aria-hidden="true"><i /><i /><i /></span>
              <strong>{item.label}</strong>
              <span className="muted">{item.description}</span>
            </label>
          ))}
        </div>
        <p>Saved in this browser only.</p>
      </article>
      <article className="panel">
        <h2>Assistant</h2>
        <label>
          <input
            type="checkbox"
            checked={flags.copilot.enabled}
            onChange={event => updateFlags({ copilot: { ...flags.copilot, enabled: event.target.checked } })}
          />{' '}
          Enable the assistant in this browser
        </label>
        <p>This hides the assistant and prevents new chat requests from this console. It does not disable the API or cancel requests already sent.</p>
      </article>
      <ModelProviderSettings />
    </section>
  );
}
