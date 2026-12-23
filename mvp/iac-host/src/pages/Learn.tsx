import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import CoverageView from '../components/learn/CoverageView';
import LessonView from '../components/learn/LessonView';
import DirectView from '../components/learn/DirectView';
import PathChooser from '../components/learn/PathChooser';
import { saveTrack, savedTrack } from '../components/learn/learnTrack';
import type { Track } from '../components/learn/learnTrack';
import StoryView from '../components/learn/StoryView';
import { CollapseButton, PanelToolbar } from '../components/PanelToolbar';
import ViewActions, { PlayIcon } from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';
import { hactu8Api } from '../services/hactu8Api';
import type { LearningPath } from '../services/hactu8Api';

type Step = LearningPath['stages'][number]['skills'][number];

// The direct path lists the labs by family, each in number order (LLM01 to LLM10 first).
const FAMILIES: { prefix: string; title: string }[] = [
  { prefix: 'LLM', title: 'OWASP Top 10 for LLM Applications' },
  { prefix: 'ASI', title: 'OWASP Top 10 for Agentic Applications' },
  { prefix: 'AGX', title: 'Agentic gateway labs (AGX)' },
  { prefix: 'HX', title: 'Beyond the Top 10 (HX)' },
];
const shortId = (owasp: string) => owasp.split(':')[0];
const idNumber = (owasp: string) => Number(shortId(owasp).replace(/^\D+/, '')) || 0;
function byFamily(steps: Step[]) {
  const families = FAMILIES.map((f) => ({
    ...f,
    skills: steps.filter((s) => shortId(s.owasp).replace(/\d+$/, '') === f.prefix)
      .sort((a, b) => idNumber(a.owasp) - idNumber(b.owasp)),
  }));
  const listed = new Set(families.flatMap((f) => f.skills.map((s) => s.id)));
  const other = steps.filter((s) => !listed.has(s.id));
  return other.length ? [...families, { prefix: '', title: 'Other labs', skills: other }] : families;
}

export default function Learn({ collapsed, onToggle, controls }: {
  collapsed: boolean; onToggle: () => void; controls: ViewControls;
}) {
  const [path, setPath] = useState<LearningPath | null>(null);
  const [error, setError] = useState('');
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const [track, setTrack] = useState<Track | null>(savedTrack);

  useEffect(() => {
    hactu8Api.path().then(setPath).catch((err: Error) => setError(err.message));
  }, []);

  const steps = path?.stages.flatMap((stage) => stage.skills) || [];
  const view = params.get('view');
  const showCatalog = view === 'catalog';
  // A first visit (no lab, no view) opens Start here, where the learner picks the whimsical or the direct path.
  const showChooser = view === 'start' || (!view && !params.get('lab'));
  const showStory = view === 'story';
  const showDirect = view === 'direct';
  const showLesson = !showCatalog && !showChooser && !showStory && !showDirect;
  const direct = track === 'direct';
  const families = byFamily(steps);
  const firstLab = (direct ? families[0]?.skills[0]?.id : steps[0]?.id) || 'llm01';
  const selected = steps.find((s) => s.id === params.get('lab')) || steps.find((s) => s.has_lesson) || steps[0];
  const pick = (next: Track) => {
    saveTrack(next);
    setTrack(next);
    setParams({ view: next });
  };
  const labButton = (s: Step, label: string) => (
    <button type="button" className={showLesson && selected?.id === s.id ? 'selected' : ''}
      onClick={() => setParams({ lab: s.id })}>
      {label}
      <small>{s.has_lesson ? 'Lesson ready' : 'No lesson yet'}</small>
    </button>
  );

  return (
    <section className={`page split-page${collapsed ? ' split-page--collapsed' : ''}`}>
      <nav className="run-list learn-path" aria-label="Learning path">
        <PanelToolbar label="LABS" collapsed={collapsed}>
          <CollapseButton collapsed={collapsed} side="left" name="learning path" onToggle={onToggle} />
        </PanelToolbar>
        <div className="panel-list-content" hidden={collapsed}>
          <button type="button" className={showChooser ? 'selected' : ''} onClick={() => setParams({ view: 'start' })}>
            Start here
            <small>{direct ? 'On the direct path' : track === 'story' ? 'On the whimsical path' : 'Whimsical or direct path'}</small>
          </button>
          {direct ? (
            <button type="button" className={showDirect ? 'selected' : ''} onClick={() => setParams({ view: 'direct' })}>
              How a lab works
              <small>One page, no story</small>
            </button>
          ) : (
            <button type="button" className={showStory ? 'selected' : ''} onClick={() => setParams({ view: 'story' })}>
              The story
              <small>The Wolf, the Lamb and Big Field Jumpers Co.</small>
            </button>
          )}
          <button type="button" className={showCatalog ? 'selected' : ''} onClick={() => setParams({ view: 'catalog' })}>
            Attack catalog
            <small>Every known technique and its coverage</small>
          </button>
          <h2>{direct ? 'Labs by number' : 'Learning path'}</h2>
          {error && <div className="alert error">API unavailable: {error}</div>}
          {direct && path && families.filter((f) => f.skills.length).map((f) => (
            <div key={f.title} className="learn-stage">
              <h3>{f.title}</h3>
              <ul className="learn-family">
                {f.skills.map((s) => <li key={s.id}>{labButton(s, `${shortId(s.owasp)} ${s.risk}`)}</li>)}
              </ul>
            </div>
          ))}
          {!direct && path?.stages.map((stage) => (
            <div key={stage.id} className="learn-stage">
              <h3>{stage.title}</h3>
              <small className="muted">{stage.summary}</small>
              {stage.skills.length ? (
                <ol start={stage.skills[0].step}>
                  {stage.skills.map((s) => (
                    <li key={s.id}>{labButton(s, `${s.owasp} ${s.risk}`)}</li>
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
            <h1>{showChooser ? 'Start here: choose your path' : showStory ? 'The story: the Wolf and the Lamb'
              : showDirect ? 'How a lab works' : showCatalog ? 'Attack catalog'
              : selected ? (direct ? shortId(selected.owasp) : `Step ${selected.step}: ${selected.owasp}`) : 'Learn'}</h1>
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
        {showChooser && <PathChooser current={track} onPick={pick} />}
        {showStory && <StoryView onStart={() => setParams({ lab: firstLab })} />}
        {showDirect && <DirectView onStart={() => setParams({ lab: firstLab })} />}
        {showLesson && selected && (selected.has_lesson ? <LessonView skillId={selected.id} track={direct ? 'direct' : 'story'} />
          : <div className="panel empty-state"><h2>No lesson yet</h2>
            <p>This lab runs, but its lesson is still to be written. Run it to see the four acts.</p></div>)}
      </div>
    </section>
  );
}
