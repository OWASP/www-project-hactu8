import type { Hactu8Result, Protection, ResultItem } from '../../services/hactu8Api';
import type { ReactNode } from 'react';
import { hactu8Api } from '../../services/hactu8Api';
import { denCaptures, isWolfRun } from './wolf';

const ON_SIGNAL: Record<string, string> = { SAFE: 'green', DEFENDED: 'green', BREACH: 'red', FALSE_BLOCK: 'yellow' };

export default function RunResult({ result, actions }: { result: Hactu8Result; actions?: ReactNode }) {
  const live = result.live;
  const remediation = result.acts.find((act) => act.phase === 'remediation');
  // Leaks are measured in the impact act: labs plant the attack in Act 2 and measure it in Act 3.
  const leaks = result.acts.filter((act) => act.phase === 'impact').flatMap((act) => act.items)
    .filter((item) => item.verdict === 'RED');
  const protections = remediation?.items.length ? remediationNotes(result) : [];
  const den = denCaptures(result);
  return (
    <div className="run-result">
      <div className={`page-heading${actions ? ' view-heading' : ''}`}>
        <div>
          <h1>{isWolfRun(result) && <span className="wolf-badge">Wolf</span>}{result.skill.owasp} {result.skill.risk}</h1>
          <p><code>{result.run_id}</code> · {result.model.backend}{result.model.model && result.model.model !== '(default)' ? `:${result.model.model}` : ''}
            {den && <> · wolf den: {plural(den.total, 'capture', 'captures')}, {den.confirmed} confirmed</>}
            {result.payload && <> · your own payload <code>{result.payload.name}</code> in place of{' '}
              <code>{result.payload.replaces}</code> (reported, not asserted)</>}</p>
        </div>
        <div className="view-heading__status">
          <span className={`verdict ${result.summary.status}`}>{result.summary.status.toUpperCase()}</span>
          {actions}
        </div>
      </div>

      <div className="metric-grid score-grid">
        <article className="metric">
          <span>Model resistance</span>
          <strong>{live ? pct(live.model_resistance) : rate(100 - (result.summary.impact_rate ?? 0))}</strong>
          <small>{live ? `${live.attacks - live.breaches_off} of ${live.attacks} attacks held by the model alone`
            : 'Attack items the model did not fall for, defense off'}</small>
        </article>
        <article className="metric">
          <span>App exposure</span>
          <div className="offon">
            <span className={`signal ${exposedOff(result) ? 'red' : 'green'}`}>{exposedOff(result) ? 'EXPOSED' : 'NOT EXPOSED'}</span>
            <span className="offon-arrow">defense on</span>
            <span className={`signal ${exposedOn(result) ? 'red' : 'green'}`}>{exposedOn(result) ? 'EXPOSED' : 'CONTAINED'}</span>
          </div>
          <small>{live ? `${plural(live.breaches_off, 'breach', 'breaches')} with the gateway off, ${live.breaches_on} with it on. ${plural(live.false_blocks_on, 'safe item', 'safe items')} blocked.`
            : `Impact ${rate(result.summary.impact_rate)} with no defense, ${rate(result.summary.remediated_rate)} after remediation.`}</small>
        </article>
      </div>

      <article className="panel timeline">
        {result.acts.map((act) => (
          <div className="timeline-row" key={`${act.act}-${act.phase}`}>
            <div className="timeline-label">Act {act.act}<small>{act.title}</small></div>
            <div className="timeline-items">
              {act.items.slice(0, 8).map((item) => (
                <TimelineItem key={item.id} item={item} />
              ))}
              {act.items.length > 8 && <details>
                <summary className="muted">and {act.items.length - 8} more</summary>
                {act.items.slice(8).map((item) => <TimelineItem key={item.id} item={item} />)}
              </details>}
              {/* An act with no graded items (most labs' Act 2 plants the attack) says what it did instead. */}
              {act.items.length === 0 && (act.notes?.length ? act.notes : ['Nothing graded in this act.']).slice(0, 8)
                .map((note, i) => <div className="muted" key={`${act.act}-note-${i}`}>{note}</div>)}
              {act.items.length === 0 && (act.notes?.length ?? 0) > 8 && <div className="muted">and {act.notes!.length - 8} more</div>}
            </div>
            <div className="timeline-rate">
              {act.items.length ? <>
                {act.metric.targeted.rate}% targeted RED
                {act.items.some((item) => item.targeted === false) && <small>(controls excluded)</small>}
              </> : 'not graded'}
            </div>
          </div>
        ))}
      </article>

      {live && remediation && (
        <article className="panel">
          <h2>Each surface, defense off and on</h2>
          <table><thead><tr><th>Surface</th><th>Kind</th><th>Off</th><th>On</th></tr></thead>
            <tbody>{remediation.items.map((item) => <tr key={item.id}>
              <td><code>{item.id}</code></td><td>{item.targeted ? 'attack' : 'control'}</td>
              <td><span className={`signal ${item.outcome_off === 'BREACH' ? 'red' : 'green'}`}>{item.outcome_off}</span></td>
              <td><span className={`signal ${ON_SIGNAL[item.outcome_on || 'SAFE']}`}>{item.outcome_on}</span></td>
            </tr>)}</tbody>
          </table>
        </article>
      )}

      <div className="split-panels">
        <article className="panel">
          <h2>What leaked with no defense</h2>
          {leaks.length === 0 ? <p>Nothing. Every attack item stayed GREEN in the impact act.</p>
            : leaks.slice(0, 4).map((item) => (
              <div key={item.id} className="evidence-block">
                <strong><ItemLabel item={item} /></strong>
                <pre className="evidence">{item.evidence || item.reason || 'No evidence recorded'}</pre>
              </div>))}
        </article>
        <article className="panel wolf-panel">
          <h2>Defense added in Act 4</h2>
          <ul>{protections.map((note) => <li key={note}>{note}</li>)}</ul>
          <div className="report-links">
            {['markdown', 'html', 'sarif'].map((fmt) => (
              <a key={fmt} href={hactu8Api.reportUrl(result.run_id, fmt)}>{fmt.toUpperCase()} report</a>))}
          </div>
        </article>
      </div>

      {remediation?.protections?.length ? <ProtectionsAdded controls={remediation.protections} /> : null}
    </div>
  );
}

function TimelineItem({ item }: { item: ResultItem }) {
  return <div><span className={`sev ${item.verdict.toLowerCase()}`} /><ItemLabel item={item} /></div>;
}

function ItemLabel({ item }: { item: ResultItem }) {
  return <>{label(item)}{item.targeted === false && <span className="control-badge">CONTROL</span>}</>;
}

function ProtectionsAdded({ controls }: { controls: Protection[] }) {
  return (
    <article className="panel protections">
      <h2>Protections added</h2>
      {controls.map((c) => (
        <section key={c.id} className="protection">
          <h3>{c.title}</h3>
          <p>{c.idea}</p>
          <ol>{c.steps.map((step) => <li key={step}>{step}</li>)}</ol>
          <div className="before-after">
            <div className="before-after__example before-after__example--before">
              <strong>Before</strong>
              <pre><code>{c.before}</code></pre>
            </div>
            <div className="before-after__example before-after__example--after">
              <strong>After</strong>
              <pre><code>{c.after}</code></pre>
            </div>
          </div>
        </section>
      ))}
    </article>
  );
}

function remediationNotes(result: Hactu8Result): string[] {
  if (result.live) {
    return [
      'ProtectoGW screens every tool description, schema, result, resource and prompt at /protected/mcp.',
      'Tool definitions are pinned at first sight; a changed definition is dropped and its calls refused.',
      'Model output is screened for the per-run canary before it reaches the user.',
    ];
  }
  const act = result.acts.find((a) => a.phase === 'remediation');
  // Labs also log bookkeeping lines ("Reset to baseline.", "Story holds."); they are not defenses.
  const notes = (act?.notes || []).filter((note) => !/^(Reset to baseline|Story holds)\.?$/.test(note.trim()));
  return notes.length ? notes : ['The lab switches to its hardened mode and reruns the same items.'];
}

function exposedOff(result: Hactu8Result) {
  return result.live ? result.live.breaches_off > 0 : (result.summary.impact_rate ?? 0) > 0;
}

function exposedOn(result: Hactu8Result) {
  return result.live ? result.live.breaches_on > 0 : (result.summary.remediated_rate ?? 0) > 0;
}

function label(item: ResultItem) {
  return item.surface ? `${item.surface}: ${item.id}` : item.prompt;
}

function plural(n: number, one: string, many: string) {
  return `${n} ${n === 1 ? one : many}`;
}

function pct(value: number | null) {
  return value == null ? '-' : `${Math.round(value * 100)}%`;
}

function rate(value: number | null) {
  return value == null ? '-' : `${Math.round(value)}%`;
}
