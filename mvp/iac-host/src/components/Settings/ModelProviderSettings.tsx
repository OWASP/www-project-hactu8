import { useEffect, useRef, useState } from 'react';
import { useModelProvider } from '../../contexts/ModelProviderContext';
import copilotService from '../../services/copilotService';
import {
  MODEL_BASE_URLS,
  createConfigId,
  getProviderModels,
  getProviderOptions,
  providerRequiresBaseUrl,
} from '../../services/modelProviderService';
import type { ModelProviderConfig, ModelProviderId, ModelRegistryResponse } from '../../types/modelProvider';

const EMPTY_FORM = {
  providerId: 'openai' as ModelProviderId,
  model: getProviderModels('openai')[0] || '',
  apiKey: '',
  baseUrl: '',
};

export default function ModelProviderSettings() {
  const { configs, defaultConfigId, addConfig, updateConfig, removeConfig, setDefaultConfig } = useModelProvider();
  const [registry, setRegistry] = useState<ModelRegistryResponse | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [status, setStatus] = useState('');
  const sectionRef = useRef<HTMLElement>(null);

  const providerOptions = getProviderOptions(registry);
  const modelOptions = getProviderModels(form.providerId, registry);
  const requiresBaseUrl = providerRequiresBaseUrl(form.providerId, registry);

  useEffect(() => {
    copilotService.getModelRegistry()
      .then(setRegistry)
      .catch(error => {
        console.warn('Model registry unavailable; using bundled provider definitions.', error);
      });
  }, []);

  useEffect(() => {
    if (localStorage.getItem('iac-settings-section') === 'modelProvider') {
      sectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      localStorage.removeItem('iac-settings-section');
    }
  }, []);

  function updateProvider(providerId: ModelProviderId) {
    const models = getProviderModels(providerId, registry);
    setForm(current => ({
      ...current,
      providerId,
      model: models[0] || '',
      baseUrl: MODEL_BASE_URLS[providerId] || '',
    }));
  }

  function editConfig(config: ModelProviderConfig) {
    setEditingId(config.id);
    setForm({
      providerId: config.providerId,
      model: config.model,
      apiKey: config.apiKey || '',
      baseUrl: config.baseUrl || '',
    });
    setStatus('');
  }

  function resetForm() {
    const providerId = providerOptions[0]?.id || 'openai';
    setEditingId(null);
    setForm({
      providerId,
      model: getProviderModels(providerId, registry)[0] || '',
      apiKey: '',
      baseUrl: MODEL_BASE_URLS[providerId] || '',
    });
  }

  function saveProvider(event: React.FormEvent) {
    event.preventDefault();
    const config: ModelProviderConfig = {
      id: editingId || createConfigId(),
      providerId: form.providerId,
      model: form.model.trim(),
      apiKey: form.apiKey.trim() || undefined,
      baseUrl: form.baseUrl.trim() || undefined,
      updatedAt: new Date().toISOString(),
    };

    if (editingId) {
      updateConfig(config);
      setStatus('Model provider updated.');
    } else {
      addConfig(config);
      setStatus('Model provider added and available to HACTU8 Assistant.');
    }
    resetForm();
  }

  const canSave = Boolean(form.model.trim()) && (!requiresBaseUrl || Boolean(form.baseUrl.trim()));

  return (
    <section ref={sectionRef} id="model-provider" className="model-provider-settings">
      <div className="model-provider-settings__heading">
        <div>
          <h2>Model providers</h2>
          <p>Configure the models used by HACTU8 Assistant. Credentials are stored in this browser.</p>
        </div>
        {configs.length > 0 && (
          <span className="status-pill">{configs.length} configured</span>
        )}
      </div>

      <article className="panel">
        {configs.length > 0 ? (
          <div className="model-provider-list">
            {configs.map(config => (
              <div className="model-provider-row" key={config.id}>
                <div>
                  <strong>{config.providerId}</strong>
                  <span>{config.model}</span>
                  {config.baseUrl && <small>{config.baseUrl}</small>}
                </div>
                <div className="model-provider-row__actions">
                  {config.id === defaultConfigId ? (
                    <span className="model-provider-default">Default</span>
                  ) : (
                    <button type="button" onClick={() => setDefaultConfig(config.id)}>Make default</button>
                  )}
                  <button type="button" onClick={() => editConfig(config)}>Edit</button>
                  <button
                    type="button"
                    className="danger-button"
                    onClick={() => {
                      removeConfig(config.id);
                      if (editingId === config.id) resetForm();
                    }}
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="model-provider-empty">No model providers configured yet.</p>
        )}
      </article>

      <article className="panel">
        <form className="model-provider-form" onSubmit={saveProvider}>
          <div className="model-provider-form__heading">
            <h3>{editingId ? 'Edit provider' : 'Add provider'}</h3>
            {editingId && <button type="button" onClick={resetForm}>Cancel</button>}
          </div>

          <div className="form-grid">
            <label>
              Provider
              <select
                value={form.providerId}
                onChange={event => updateProvider(event.target.value as ModelProviderId)}
              >
                {providerOptions.map(provider => (
                  <option key={provider.id} value={provider.id}>{provider.label}</option>
                ))}
              </select>
            </label>
            <label>
              Model
              {modelOptions.length > 0 && form.providerId !== 'custom' ? (
                <select value={form.model} onChange={event => setForm({ ...form, model: event.target.value })}>
                  {modelOptions.map(model => <option key={model} value={model}>{model}</option>)}
                </select>
              ) : (
                <input
                  value={form.model}
                  onChange={event => setForm({ ...form, model: event.target.value })}
                  placeholder="Model identifier"
                  required
                />
              )}
            </label>
            <label>
              API key
              <input
                type="password"
                value={form.apiKey}
                onChange={event => setForm({ ...form, apiKey: event.target.value })}
                autoComplete="off"
                placeholder="Optional when supplied by the backend"
              />
            </label>
            <label>
              Base URL
              <input
                type="url"
                value={form.baseUrl}
                onChange={event => setForm({ ...form, baseUrl: event.target.value })}
                placeholder={requiresBaseUrl ? 'Required provider endpoint' : 'Optional proxy or compatible endpoint'}
                required={requiresBaseUrl}
              />
            </label>
          </div>

          <div className="model-provider-form__footer">
            {status && <span role="status">{status}</span>}
            <button className="primary-button" type="submit" disabled={!canSave}>
              {editingId ? 'Save changes' : 'Add provider'}
            </button>
          </div>
        </form>
      </article>
    </section>
  );
}
