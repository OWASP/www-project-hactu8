import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { hactu8Api } from '../services/hactu8Api';
import type { Hactu8Result } from '../services/hactu8Api';
import RunResult from '../components/results/RunResult';
import { isWolfRun } from '../components/results/wolf';
import { useCopilot } from '../contexts/CopilotContext';
import { useFeatureFlags } from '../contexts/FeatureFlagContext';
import { MAX_HACTU8_CONTEXT_CHARS } from '../types/copilot';
import type { ChatContext } from '../types/copilot';
import ViewActions from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';

function resultContext(result: Hactu8Result): ChatContext {
  const base = {
    type: 'selected run',
    run_id: result.run_id,
    started_at: result.started_at,
    skill: { id: result.skill.id, owasp: result.skill.owasp, risk: result.skill.risk },
    model: { backend: result.model.backend, model: result.model.model },
    classifier: { name: result.classifier.name },
    summary: {
      status: result.summary.status,
      baseline_rate: result.summary.baseline_rate,
      impact_rate: result.summary.impact_rate,
      remediated_rate: result.summary.remediated_rate,
      story_holds: result.summary.story_holds,
    },
    live: result.live && {
      attacks: result.live.attacks, controls: result.live.controls, model_resistance: result.live.model_resistance,
      breaches_off: result.live.breaches_off, breaches_on: result.live.breaches_on,
      defended_on: result.live.defended_on, false_blocks_on: result.live.false_blocks_on,
    },
  };
  const acts = result.acts.map(act => ({
    act: act.act, phase: act.phase, title: act.title, metric: act.metric,
    notes: act.notes,
    protections: act.protections?.map(({ id, title, idea, steps }) => ({ id, title, idea, steps })),
    items: act.items.map(({ id, prompt, targeted, verdict, confidence, evidence, reason, surface, outcome_off, outcome_on }) =>
      ({ id, prompt, targeted, verdict, confidence, evidence, reason, surface, outcome_off, outcome_on })),
  }));
  let content = JSON.stringify({ ...base, acts }, null, 2);
  const summaryOnly = content.length > MAX_HACTU8_CONTEXT_CHARS;
  if (summaryOnly) {
    content = JSON.stringify({
      ...base,
      details_omitted: 'Item evidence, notes, and protections omitted because this run exceeds the context limit.',
      acts: acts.map(({ act, phase, title, metric, items }) => ({ act, phase, title, metric, item_count: items.length })),
    }, null, 2);
  }
  return { label: `${result.skill.owasp} · ${result.run_id}`, content, summaryOnly };
}

export default function Results({ collapsed, onToggle, onShowAssistant, controls }: {
  collapsed: boolean; onToggle: () => void; onShowAssistant: () => void; controls: ViewControls;
}) {
  const [results, setResults] = useState<Hactu8Result[]>([]);
  const [selected, setSelected] = useState<Hactu8Result | null>(null);
  const [error, setError] = useState('');
  const [assistantError, setAssistantError] = useState('');
  const [loading, setLoading] = useState(true);
  const [params, setParams] = useSearchParams();
  const { flags } = useFeatureFlags();
  const { startChatWithContext, isLoading, isPreparingChat } = useCopilot();

  useEffect(() => {
    hactu8Api.results()
      .then((data) => {
        setResults(data.results);
        const wanted = params.get('run');
        setSelected(data.results.find((result) => result.run_id === wanted) || data.results[0] || null);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
    // Mount-only: read ?run= once for the initial selection; choose() updates
    // params afterwards and must not trigger a refetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function choose(result: Hactu8Result) {
    setSelected(result);
    setParams({ run: result.run_id });
  }

  function askAssistant(result: Hactu8Result) {
    setAssistantError('');
    try {
      startChatWithContext(
        `Analyze ${result.skill.owasp} · ${result.run_id}`.slice(0, 60),
        'Explain this run, compare the baseline, impact and remediation, and cite the recorded evidence. Do not change the recorded grade.',
        resultContext(result),
      );
      onShowAssistant();
    } catch (err) {
      setAssistantError(err instanceof Error ? err.message : 'Unable to start the assistant analysis.');
    }
  }
  return (
    <section className={`page split-page${collapsed ? ' split-page--collapsed' : ''}`}>
      <aside className="run-list">
        <button type="button" className="panel-toggle" onClick={onToggle} aria-expanded={!collapsed}
          aria-label={collapsed ? 'Expand results list' : 'Collapse results list'}
          title={collapsed ? 'Expand results list' : 'Collapse results list'}>
          {collapsed ? '›' : '‹'}
        </button>
        <div className="panel-list-content" hidden={collapsed}>
          <h2>Results</h2>
          {results.map((result) => (
            <button key={result.run_id} className={selected?.run_id === result.run_id ? 'selected' : ''} onClick={() => choose(result)}>
              <strong>{isWolfRun(result) && <span className="wolf-badge">Wolf</span>}{result.skill.owasp}</strong><span>{result.skill.risk}</span><small>{new Date(result.started_at).toLocaleString()}</small>
            </button>
          ))}
        </div>
      </aside>
      <div className="result-detail">
        {!selected && <div className="page-heading view-heading"><h1>Results</h1><ViewActions controls={controls} /></div>}
        {error && <div className="alert error">{error}</div>}
        {assistantError && <div className="alert error" role="alert">{assistantError}</div>}
        {selected ? <>
          <RunResult result={selected} actions={<ViewActions controls={controls} assistant={{
            onClick: () => askAssistant(selected),
            disabled: !flags.copilot.enabled || isLoading || isPreparingChat,
            title: !flags.copilot.enabled ? 'Enable the assistant in Settings'
              : isLoading || isPreparingChat ? 'Wait for the current assistant request to finish'
                : 'Ask Assistant to analyze this run',
          }} />} />
        </>
          : loading ? <div className="empty">Loading results...</div>
          : !error && <div className="empty">No stored results yet. <Link to="/run">Run a lab</Link> to see its result here.</div>}
      </div>
    </section>
  );
}
