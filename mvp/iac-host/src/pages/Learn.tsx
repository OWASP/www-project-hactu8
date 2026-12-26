import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import CoverageView from '../components/learn/CoverageView';
import LessonView from '../components/learn/LessonView';
import StoryView from '../components/learn/StoryView';
import { CollapseButton, PanelToolbar } from '../components/PanelToolbar';
import ViewActions, { PlayIcon } from '../components/ViewActions';
import type { ViewControls } from '../components/ViewActions';
import { hactu8Api } from '../services/hactu8Api';
import type { LearningPath, ProfileLab, ProfilesOverview, ProfileView, TrackView } from '../services/hactu8Api';

// The section a role track opens a lesson at.
const TRACK_FOCUS: Record<string, string> = { red: 'Going deeper', blue: 'The defense, and why it holds' };

export default function Learn({ collapsed, onToggle, controls }: {
  collapsed: boolean; onToggle: () => void; controls: ViewControls;
}) {
  const [path, setPath] = useState<LearningPath | null>(null);
  const [overview, setOverview] = useState<ProfilesOverview | null>(null);
  const [ranked, setRanked] = useState<ProfileView | null>(null);
  const [trackView, setTrackView] = useState<TrackView | null>(null);
  const [error, setError] = useState('');
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const track = params.get('track') === 'red' || params.get('track') === 'blue' ? params.get('track')! : '';
  const profile = params.get('profile') || '';

  useEffect(() => {
    hactu8Api.path().then(setPath).catch((err: Error) => setError(err.message));
    hactu8Api.profiles().then(setOverview).catch((err: Error) => setError(err.message));
  }, []);

  useEffect(() => {
    let live = true;
    setRanked(null);
    setTrackView(null);
    if (track) {
      hactu8Api.track(track, profile).then((v) => { if (live) setTrackView(v); })
        .catch((err: Error) => { if (live) setError(err.message); });
    } else if (profile) {
      hactu8Api.profile(profile).then((v) => { if (live) setRanked(v); })
        .catch((err: Error) => { if (live) setError(err.message); });
    }
    return () => { live = false; };
  }, [track, profile]);

  // Keep the chosen track and profile while moving between labs and views.
  const go = (next: Record<string, string>) => {
    const keep: Record<string, string> = {};
    if (track) keep.track = track;
    if (profile) keep.profile = profile;
    setParams({ ...keep, ...next });
  };
  const choose = (key: 'track' | 'profile', value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next);
  };

  const steps = path?.stages.flatMap((stage) => stage.skills) || [];
  const showCatalog = params.get('view') === 'catalog';
  // A first visit (no lab, no view) opens the story, so the cast is met before step 1.
  const showStory = params.get('view') === 'story' || (!params.get('view') && !params.get('lab'));
  const showLesson = !showCatalog && !showStory;
  const selected = steps.find((s) => s.id === params.get('lab')) || steps.find((s) => s.has_lesson) || steps[0];
  const chosenTrack = overview?.tracks.find((t) => t.id === track);
  const chosenProfile = overview?.profiles.find((p) => p.id === profile);

  const labButton = (lab: ProfileLab, note: string, key?: string) => (
    <li key={key || lab.id}>
      <button type="button" className={showLesson && selected?.id === lab.id ? 'selected' : ''}
        onClick={() => go({ lab: lab.id })}>
        {lab.owasp} {lab.risk}
        <small>{note}</small>
      </button>
    </li>
  );
  const riskNote = (lab: ProfileLab) => (lab.band ? `${lab.band} risk (${lab.score}) · step ${lab.step}` : `step ${lab.step}`);

  return (
    <section className={`page split-page${collapsed ? ' split-page--collapsed' : ''}`}>
      <nav className="run-list learn-path" aria-label="Learning path">
        <PanelToolbar label="LABS" collapsed={collapsed}>
          <CollapseButton collapsed={collapsed} side="left" name="learning path" onToggle={onToggle} />
        </PanelToolbar>
        <div className="panel-list-content" hidden={collapsed}>
          <button type="button" className={showStory ? 'selected' : ''} onClick={() => go({ view: 'story' })}>
            Start here
            <small>The Wolf, the Lamb and Big Field Jumpers Co.</small>
          </button>
          <button type="button" className={showCatalog ? 'selected' : ''} onClick={() => go({ view: 'catalog' })}>
            Attack catalog
            <small>Every known technique and its coverage</small>
          </button>
          {overview && (
            <div className="learn-filters">
              <label>
                Way through
                <select value={track} onChange={(e) => choose('track', e.target.value)}>
                  <option value="">Learning path (story order)</option>
                  {overview.tracks.map((t) => <option key={t.id} value={t.id}>{t.name} · {t.plain.toLowerCase()}</option>)}
                </select>
              </label>
              <label>
                Your application
                <select value={profile} onChange={(e) => choose('profile', e.target.value)}>
                  <option value="">Any application</option>
                  {overview.profiles.map((p) => <option key={p.id} value={p.id}>{p.title} · {p.labs}</option>)}
                </select>
              </label>
              {(chosenTrack || chosenProfile) && (
                <small className="muted">
                  {chosenTrack?.summary} {chosenProfile?.summary}
                </small>
              )}
            </div>
          )}
          {error && <div className="alert error">API unavailable: {error}</div>}
          {trackView && (
            <>
              <h2>{trackView.name}</h2>
              {trackView.groups.length === 0 && <p className="muted">No labs for this application on this track.</p>}
              {trackView.groups.map((group) => (
                <div key={group.id} className="learn-stage">
                  <h3>{group.title}</h3>
                  {group.note && <small className="muted">{group.note}</small>}
                  {group.labs && (
                    <ul>{group.labs.map((lab) => labButton(lab,
                      lab.payload ? `Rewrite ${lab.payload.split('/').pop()} · step ${lab.step}`
                        : `Edit its asset files · step ${lab.step}`))}</ul>
                  )}
                  {group.controls?.map((control) => (
                    <div key={control.id} className="learn-control">
                      <h4>{control.title}</h4>
                      <ul>{control.labs.map((lab) => labButton(lab, `step ${lab.step}`, `${control.id}-${lab.id}`))}</ul>
                    </div>
                  ))}
                </div>
              ))}
            </>
          )}
          {ranked && (
            <div className="learn-stage">
              <h2>{ranked.title}</h2>
              <small className="muted">Highest risk first, by the {ranked.order}.</small>
              <ol>{ranked.labs.map((lab) => labButton(lab, riskNote(lab)))}</ol>
            </div>
          )}
          {!track && !profile && <h2>Learning path</h2>}
          {!track && !profile && path?.stages.map((stage) => (
            <div key={stage.id} className="learn-stage">
              <h3>{stage.title}</h3>
              <small className="muted">{stage.summary}</small>
              {stage.skills.length ? (
                <ol start={stage.skills[0].step}>
                  {stage.skills.map((s) => (
                    <li key={s.id}>
                      <button type="button" className={showLesson && selected?.id === s.id ? 'selected' : ''}
                        onClick={() => go({ lab: s.id })}>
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
          ? navigate('/run?lab=lamb-live') : go({ lab }))} />}
        {showStory && <StoryView onStart={() => go({ lab: steps[0]?.id || 'llm01' })} />}
        {showLesson && selected && (selected.has_lesson ? <LessonView skillId={selected.id} focus={TRACK_FOCUS[track]} />
          : <div className="panel empty-state"><h2>No lesson yet</h2>
            <p>This lab runs, but its lesson is still to be written. Run it to see the four acts.</p></div>)}
      </div>
    </section>
  );
}
