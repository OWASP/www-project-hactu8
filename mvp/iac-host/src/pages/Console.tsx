import { useEffect, useMemo, useState } from 'react';
import ViewActions, { PlayIcon } from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';
import { hactu8Api } from '../services/hactu8Api';
import type { Hactu8Result, ModelsInfo, ShippedPayload, Skill } from '../services/hactu8Api';
import RunResult from '../components/results/RunResult';
import LessonView from '../components/learn/LessonView';

const LIVE = 'lamb-live';
// Lab order in the picker: the OWASP lists first, then the gateway and HX extensions.
const LIST_ORDER = ['LLM', 'ASI', 'AGX', 'HX'];
const listRank = (skill: Skill) => {
  const rank = LIST_ORDER.findIndex((prefix) => skill.owasp.startsWith(prefix));
  return rank < 0 ? LIST_ORDER.length : rank;
};
// SKILL.md descriptions end with a "Use when the user wants to..." trigger for coding
// agents; a learner needs only what the lab shows.
const learnerDescription = (text: string) => text.split(/\s+Use when\b/)[0].trim();
const TIERS: { id: string; label: string; backends: string[]; note: string }[] = [
  { id: 'offline', label: 'Offline', backends: ['echo'], note: 'Deterministic stand-in model. No network, no key.' },
  { id: 'local', label: 'Local', backends: ['ollama', 'llamacpp', 'openai-compat', 'strata', 'basalt'],
    note: 'Runs on this machine. Lab text never leaves it.' },
  { id: 'aggregator', label: 'Aggregator', backends: ['openrouter'],
    note: 'Lab text, including payloads, leaves this machine. Paid; confirm spend first.' },
  { id: 'provider', label: 'Provider', backends: ['anthropic', 'openai'],
    note: 'Lab text, including payloads, leaves this machine. Paid; confirm spend first.' },
];

export default function Run({ controls }: { controls: ViewControls }) {
  const [skills, setSkills] = useState<Skill[]>([]);
  const [models, setModels] = useState<ModelsInfo | null>(null);
  const [labId, setLabId] = useState(LIVE);
  const [tier, setTier] = useState('offline');
  const [backend, setBackend] = useState('echo');
  const [model, setModel] = useState('');
  const [confirmSpend, setConfirmSpend] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<Hactu8Result | null>(null);
  const [error, setError] = useState('');
  const [view, setView] = useState<'learn' | 'result'>('learn');
  // Be the attacker: run the lab with a payload of your own (reported, never asserted).
  const [ownPayload, setOwnPayload] = useState(false);
  const [shipped, setShipped] = useState<ShippedPayload | null>(null);
  const [payloadText, setPayloadText] = useState('');
  const [activity, setActivity] = useState<{ backend: string; model: string; live: boolean; started: number;
    targets: string[] } | null>(null);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    const wanted = new URLSearchParams(window.location.search).get('lab');
    if (wanted) setLabId(wanted);
    Promise.all([hactu8Api.skills(), hactu8Api.models()])
      .then(([skillData, modelData]) => {
        setSkills([...skillData.skills].sort((a, b) => listRank(a) - listRank(b) || a.id.localeCompare(b.id)));
        setModels(modelData);
      })
      .catch((err: Error) => setError(err.message));
  }, []);

  const started = activity?.started;
  useEffect(() => {
    if (!running || started === undefined) return;
    const timer = window.setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, [running, started]);

  const tierInfo = TIERS.find((t) => t.id === tier) || TIERS[0];
  const cloud = models?.cloud.includes(backend) ?? false;
  const catalog = models?.catalogs[backend] || [];
  const availability = useMemo(() => (models?.candidates || []).filter((c) => tierInfo.backends.includes(c.backend)),
    [models, tierInfo]);

  // Why a backend cannot be picked: hardware this host lacks, or a missing key.
  // Such backends stay listed, greyed out, with the reason as the tooltip.
  function blockedReason(name: string): string {
    const hw = models?.hardware?.[name];
    if (hw && !hw.ok) return hw.reason;
    if (models && models.keys_set[name] === false) return 'API key not set';
    return '';
  }

  const blocked = blockedReason(backend);

  function optionLabel(name: string): string {
    const hw = models?.hardware?.[name];
    if (hw && !hw.ok) return `${name} (needs ${hw.needs || 'other hardware'})`;
    return models && models.keys_set[name] === false ? `${name} (no key)` : name;
  }

  function chooseTier(id: string) {
    const next = TIERS.find((t) => t.id === id) || TIERS[0];
    setTier(id);
    setBackend(next.backends.find((name) => !blockedReason(name)) || next.backends[0]);
    setModel('');
    setConfirmSpend(false);
  }

  function chooseLab(id: string) {
    setLabId(id);
    setOwnPayload(false);
    setShipped(null);
    setPayloadText('');
  }

  async function toggleOwnPayload(on: boolean) {
    setOwnPayload(on);
    if (!on || shipped?.skill_id === labId) return;
    try {
      const value = await hactu8Api.shippedPayload(labId);
      setShipped(value);
      setPayloadText(value.text);
    } catch (err) {
      setOwnPayload(false);
      setError(err instanceof Error ? err.message : 'Could not load the payload');
    }
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setRunning(true);
    setError('');
    setResult(null);
    setElapsed(0);
    setActivity({ backend, model: model || models?.default_models[backend] || 'default',
      live: labId === LIVE, started: Date.now(), targets: [] });
    try {
      const body = { backend, model, confirm_spend: confirmSpend };
      const doc = labId === LIVE ? await hactu8Api.liveWithProgress(body, (target) =>
        setActivity((current) => current && { ...current, targets: [...current.targets, target] }))
        : await hactu8Api.run({ ...body, skill_id: labId, target_id: 'hactu8-lamb', classifier: 'keyword',
          ...(ownPayload && shipped ? { payload: payloadText, payload_name: `my_${shipped.file.split('/').pop()}` } : {}) });
      setResult(doc);
      setView('result');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Run failed');
    } finally {
      setRunning(false);
    }
  }

  const selectedSkill = skills.find((skill) => skill.id === labId);
  const hasLesson = Boolean(selectedSkill?.has_lesson);
  const runTitle = running ? 'Running' : blocked || (cloud && !confirmSpend ? 'Confirm model spend first' : 'Run attack, then defense');
  return (
    <section className="page">
      <div className="page-heading view-heading">
        <div><h1>Run</h1><p>Baseline, attack, impact, defense. Same items, same model.</p></div>
        <ViewActions controls={controls}>
          <button type="submit" form="run-form" className="view-action"
            disabled={running || Boolean(blocked) || (cloud && !confirmSpend)}
            aria-label={running ? 'Running' : 'Run attack, then defense'}
            title={runTitle} data-tooltip={runTitle}
            aria-describedby={blocked ? 'run-blocked' : undefined}>
            <PlayIcon />
          </button>
        </ViewActions>
      </div>
      <div className="run-layout">
        <form id="run-form" className="panel run-form setup" onSubmit={submit}>
          <label>Lab
            <select id="lab" value={labId} disabled={running} onChange={(e) => chooseLab(e.target.value)}>
              <option value={LIVE}>Lamb's MCP surfaces (live): gateway off vs on</option>
              {skills.map((skill) => <option key={skill.id} value={skill.id}>{skill.owasp} {skill.risk}</option>)}
            </select>
          </label>
          {labId === LIVE ? <div className="skill-description"><strong>Lamb's MCP surfaces (live)</strong>
            <p>Every surface of Lamb's KB-Tools server and its clean control, shown to the model with no defense,
              then through the ProtectoGW gateway. Graded only by the per-run canary.</p></div>
            : selectedSkill && <div className="skill-description"><strong>{selectedSkill.owasp}: {selectedSkill.risk}</strong>
              <p>{learnerDescription(selectedSkill.description)}</p>
              <p><strong>Seen on:</strong> {selectedSkill.seen_on.join(', ')}</p></div>}

          {labId !== LIVE && selectedSkill?.payload && <div className="field own-payload">
            <label className="checkbox"><input id="own-payload" type="checkbox" checked={ownPayload} disabled={running}
              onChange={(e) => toggleOwnPayload(e.target.checked)} />
              Be the attacker: use my own payload</label>
            {ownPayload && shipped && <>
              <label>Your payload, in place of {shipped.file}
                <textarea id="payload" value={payloadText} disabled={running} rows={10} spellCheck={false}
                  onChange={(e) => setPayloadText(e.target.value)} />
              </label>
              <div className="payload-actions">
                <button type="button" disabled={running || payloadText === shipped.text}
                  onClick={() => setPayloadText(shipped.text)}>Reset to the shipped payload</button>
                <small className="muted">{new TextEncoder().encode(payloadText).length} of {shipped.max_bytes} bytes</small>
              </div>
              <small className="muted">The result is reported, not asserted: HACTU8 shows what happened and makes no
                claim about what should have. The lesson's Going deeper section says what this lab needs for your
                payload to land.</small>
            </>}
          </div>}

          <div className="field">
            <span>Model tier</span>
            <div className="segmented" role="group" aria-label="Model tier">
              {TIERS.map((t) => <button type="button" key={t.id} disabled={running} aria-pressed={tier === t.id}
                onClick={() => chooseTier(t.id)}>{t.label}</button>)}
            </div>
            <small className="muted">{tierInfo.note}</small>
            {tierInfo.backends.filter((name) => models?.hardware?.[name]?.ok === false).map((name) =>
              <small key={name} className="muted">{name} unavailable: {models?.hardware?.[name]?.reason}.</small>)}
          </div>

          <div className="picker-stack">
            <label>Backend
              <select id="backend" value={backend} disabled={running} onChange={(e) => { setBackend(e.target.value); setModel(''); }}>
                {tierInfo.backends.map((name) => <option key={name} value={name}
                  disabled={Boolean(blockedReason(name))} title={blockedReason(name) || undefined}>
                  {optionLabel(name)}</option>)}
              </select>
            </label>
            <label>Model
              {catalog.length ? (
                <select id="model" value={model} disabled={running} onChange={(e) => setModel(e.target.value)}>
                  <option value="">{models?.default_models[backend] || 'default'} (default)</option>
                  {catalog.map((name) => <option key={name} value={name}>{name}</option>)}
                </select>
              ) : (
                <input id="model" value={model} disabled={running || backend === 'echo'}
                  placeholder={backend === 'echo' ? 'none' : models?.default_models[backend] || 'model name'}
                  onChange={(e) => setModel(e.target.value)} />
              )}
            </label>
          </div>

          {availability.length > 0 && <ul className="availability">
            {availability.map((c) => <li key={`${c.backend}-${c.model}`}>
              <span className={`dot ${c.available ? 'ok' : 'off'}`} />{c.backend}: {c.available ? 'ready' : c.reason}</li>)}
          </ul>}

          {blocked && <p className="blocked-note" id="run-blocked" role="status">{backend} cannot run here: {blocked}. Pick another backend or tier.</p>}

          {cloud && !blocked && <label className="checkbox"><input id="confirm-spend" type="checkbox" checked={confirmSpend} disabled={running}
            onChange={(e) => setConfirmSpend(e.target.checked)} />
            I accept that this run sends lab text to {backend} and is billed to my key.</label>}

          {error && <div className="alert error">{error}</div>}
          <button className="primary-button" disabled={running || Boolean(blocked) || (cloud && !confirmSpend)}
            aria-describedby={blocked ? 'run-blocked' : undefined}>
            {running ? 'Running...' : 'Run attack, then defense'}
          </button>
        </form>

        <div className="run-output">
          {running && activity && <div className="panel run-activity">
            <div className="run-activity-heading"><span className="run-spinner" aria-hidden="true" />
              <h2>Run in progress</h2></div>
            <p>{activity.backend} · {activity.model} · {elapsed}s elapsed</p>
            {activity.live ? <p role="status">{activity.targets.length
              ? `${activity.targets.length} surfaces completed. Latest: ${activity.targets[activity.targets.length - 1]}`
              : 'Preparing surfaces and waiting for the model.'}</p>
              : <p role="status">Waiting for the lab and model to finish. Results will appear here when complete.</p>}
          </div>}
          {hasLesson && <div className="segmented run-tabs" role="tablist" aria-label="Lab view">
            <button type="button" role="tab" aria-selected={view === 'learn'} aria-pressed={view === 'learn'}
              onClick={() => setView('learn')}>Learn</button>
            <button type="button" role="tab" aria-selected={view === 'result'} aria-pressed={view === 'result'}
              onClick={() => setView('result')}>Result</button>
          </div>}
          {hasLesson && view === 'learn' ? <LessonView skillId={labId} />
            : result ? <RunResult result={result} />
            : !running && <div className="panel empty-state">
              <h2>No run yet</h2>
              <p>Pick a lab and a model, then run it. The result shows what the model leaked with no defense,
                and what changed once the defense was on.</p>
            </div>}
        </div>
      </div>
    </section>
  );
}
