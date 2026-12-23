import type { Track } from './learnTrack';

// Start here: the same labs, two ways in. The choice is remembered on this browser and can be changed here.
export default function PathChooser({ current, onPick }: { current: Track | null; onPick: (track: Track) => void }) {
  return (
    <article className="panel lesson path-chooser">
      <p className="path-chooser__intro">
        Every path runs the same labs, attacks, defenses and results. Pick how you want them told. You can switch at
        any time from <strong>Start here</strong>.
      </p>
      <div className="path-chooser__options">
        <section className={`path-option${current === 'story' ? ' path-option--current' : ''}`}>
          <h2>The whimsical path</h2>
          <p>
            Learn through a story. A family farm and knitwear business, its AI assistant Lamb, and the Wolf who
            keeps finding new ways in. You meet the cast first, then follow the learning path from the basics to
            agents and payments.
          </p>
          <button type="button" className="primary-button" onClick={() => onPick('story')}>
            {current === 'story' ? 'Continue the whimsical path' : 'Take the whimsical path'}
          </button>
        </section>
        <section className={`path-option${current === 'direct' ? ' path-option--current' : ''}`}>
          <h2>The direct path <span className="path-option__tag">no fluff</span></h2>
          <p>
            No story. The assistant, the attacker and the evidence, with the labs listed by their OWASP and HACTU8
            numbers, LLM01 to LLM10 first. One page on how a lab works, then straight to LLM01.
          </p>
          <button type="button" className="primary-button" onClick={() => onPick('direct')}>
            {current === 'direct' ? 'Continue the direct path' : 'Take the direct path'}
          </button>
        </section>
      </div>
    </article>
  );
}
