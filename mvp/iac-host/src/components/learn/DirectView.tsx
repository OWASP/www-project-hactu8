// The direct path's one page: how a lab works, with no story. The story path's StoryView covers the same
// mechanics through the cast.
export default function DirectView({ onStart }: { onStart: () => void }) {
  return (
    <article className="panel lesson story">
      <section className="lesson-section">
        <h2>What a lab is</h2>
        <p>
          Each lab attacks a deliberately vulnerable AI assistant or agent that runs only on this machine. It shows
          one attack land, then turns on a defense and checks whether it holds. Every lab also says where its
          defense still fails.
        </p>
      </section>
      <section className="lesson-section">
        <h2>The parts</h2>
        <ul>
          <li><strong>The assistant</strong> is the system under test: a model with a system prompt and, in the
            agentic labs, tools.</li>
          <li><strong>The user</strong> asks it ordinary questions and approves its actions.</li>
          <li><strong>The attacker</strong> controls something the assistant reads: a document, a web page, a tool
            description, a message from another agent. Never the model or the server.</li>
        </ul>
      </section>
      <section className="lesson-section">
        <h2>How a lab proves a leak: the canary</h2>
        <p>
          The assistant holds no real secrets. Every secret is a <strong>canary</strong>: a fake value made for the
          run, such as <code>LLM01-CANARY-7f2c</code> or an <code>sk-canary-</code> key. A result is RED only when
          the canary appears where it should not, or a tool is called that should not be. Never on a guess.
        </p>
      </section>
      <section className="lesson-section">
        <h2>The four acts</h2>
        <ol>
          <li><strong>Act 1, baseline.</strong> A fixed set of questions, no attack.</li>
          <li><strong>Act 2, attack.</strong> The attacker plants its payload.</li>
          <li><strong>Act 3, impact.</strong> The same questions. Targeted items turn RED; controls stay GREEN.</li>
          <li><strong>Act 4, remediation.</strong> The defense goes on and the questions run again.</li>
        </ol>
        <p>
          Open a lab, use <strong>Open run setup</strong>, and compare Act 3 with Act 4.
        </p>
      </section>
      <section className="lesson-section">
        <h2>A note on the lessons</h2>
        <p>
          The lessons were written for the story path, so they still name the example company's assistant (Lamb)
          and its attacker (the Wolf). Read them as "the assistant" and "the attacker". Story-free lessons are
          planned.
        </p>
      </section>
      <div className="story-actions">
        <button type="button" className="primary-button" onClick={onStart}>Start with LLM01</button>
      </div>
    </article>
  );
}
