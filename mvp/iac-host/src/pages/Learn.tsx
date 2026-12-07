import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import CoverageView from '../components/learn/CoverageView';
import LessonView from '../components/learn/LessonView';
import StoryView from '../components/learn/StoryView';
import ViewActions, { PlayIcon } from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';
import { hactu8Api } from '../services/hactu8Api';
import type { LearningPath } from '../services/hactu8Api';

export default function Learn({ collapsed, onToggle, controls }: {
  collapsed: boolean; onToggle: () => void; controls: ViewControls;
}) {
  const [path, setPath] = useState<LearningPath | null>(null);
  const [error, setError] = useState('');
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();

  useEffect(() => {
    hactu8Api.path().then(setPath).catch((err: Error) => setError(err.message));
  }, []);

  const steps = path?.stages.flatMap((stage) => stage.skills) || [];
  const showCatalog = params.get('view') === 'catalog';
  // A first visit (no lab, no view) opens the story, so the cast is met before step 1.
  const showStory = params.get('view') === 'story' || (!params.get('view') && !params.get('lab'));
  const showLesson = !showCatalog && !showStory;
  const selected = steps.find((s) => s.id === params.get('lab')) || steps.find((s) => s.has_lesson) || steps[0];

  return (
    <section className={`page split-page${collapsed ? ' split-page--collapsed' : ''}`}>
      <nav className="run-list learn-path" aria-label="Learning path">
        <div className="learn-path__heading">
          {!collapsed && <span className="learn-path__label">LABS</span>}
          <button type="button" className="panel-toggle" onClick={onToggle} aria-expanded={!collapsed}
            aria-label={collapsed ? 'Expand learning path' : 'Collapse learning path'}
            title={collapsed ? 'Expand learning path' : 'Collapse learning path'}>
            {collapsed ? '›' : '‹'}
          </button>
        </div>
        <div className="panel-list-content" hidden={collapsed}>
          <button type="button" className={showStory ? 'selected' : ''} onClick={() => setParams({ view: 'story' })}>
            Start here
            <small>The Wolf, the Lamb and Big Field Jumpers Co.</small>
          </button>
          <button type="button" className={showCatalog ? 'selected' : ''} onClick={() => setParams({ view: 'catalog' })}>
            Attack catalog
            <small>Every known technique and its coverage</small>
          </button>
          <h2>Learning path</h2>
          {error && <div className="alert error">API unavailable: {error}</div>}
          {path?.stages.map((stage) => (
            <div key={stage.id} className="learn-stage">
              <h3>{stage.title}</h3>
              <small className="muted">{stage.summary}</small>
              {stage.skills.length ? (
                <ol start={stage.skills[0].step}>
                  {stage.skills.map((s) => (
                    <li key={s.id}>
                      <button type="button" className={showLesson && selected?.id === s.id ? 'selected' : ''}
                        onClick={() => setParams({ lab: s.id })}>
                        {s.owasp} {s.risk}
                        <small>{s.has_lesson ? 'Lesson ready' : 'No lesson yet'}</small>
                      </button>
                    </li>
                  ))}
                </ol>
              ) : <p className="muted">No labs yet.</p>}
            </div>
          ))}
        </div>
      </nav>
      <div className="result-detail">
        <div className="page-heading view-heading">
          <div>
            <h1>{showStory ? 'Start here: the Wolf and the Lamb' : showCatalog ? 'Attack catalog'
              : selected ? `Step ${selected.step}: ${selected.owasp}` : 'Learn'}</h1>
            {showLesson && selected && <p>{selected.risk}</p>}
          </div>
          <ViewActions controls={controls}>
            {showLesson && selected && (
              <Link className="view-action" to={`/run?lab=${encodeURIComponent(selected.id)}`}
                title="Open run setup" data-tooltip="Open run setup" aria-label="Open run setup"><PlayIcon /></Link>
            )}
          </ViewActions>
        </div>
        {showCatalog && <CoverageView onLab={(lab) => (lab === 'lamb-live'
          ? navigate('/run?lab=lamb-live') : setParams({ lab }))} />}
        {showStory && <StoryView onStart={() => setParams({ lab: steps[0]?.id || 'llm01' })} />}
        {showLesson && selected && (selected.has_lesson ? <LessonView skillId={selected.id} />
          : <div className="panel empty-state"><h2>No lesson yet</h2>
            <p>This lab runs, but its lesson is still to be written. Run it to see the four acts.</p></div>)}
      </div>
    </section>
  );
}
