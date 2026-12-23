import { useEffect, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import rehypeSanitize from 'rehype-sanitize';
import { hactu8Api } from '../../services/hactu8Api';
import type { Lesson } from '../../services/hactu8Api';

// Lessons link to files inside the lab folder (../README.md, assets/...). Those
// paths mean nothing in the console, so they render as code, not as links.
function LessonLink({ href, children }: { href?: string; children?: React.ReactNode }) {
  if (href && /^https?:\/\//.test(href)) {
    return <a href={href} target="_blank" rel="noreferrer">{children}</a>;
  }
  return <span className="lesson-file" title={href}>{children}</span>;
}

// Lesson pictures (the attack and defense diagrams) live in the lab's assets/ folder; the API serves them.
function lessonPicture(skillId: string) {
  return function LessonPicture({ src, alt }: { src?: string; alt?: string }) {
    const name = src?.match(/^(?:\.\/)?assets\/([^/]+)$/)?.[1];
    if (!name) return null;
    const url = hactu8Api.lessonAsset(skillId, name);
    return (
      <a href={url} target="_blank" rel="noreferrer" title="Open full size">
        <img className="lesson-picture" src={url} alt={alt || ''} loading="lazy" />
      </a>
    );
  };
}

export default function LessonView({ skillId, track = 'story' }: { skillId: string; track?: 'story' | 'direct' }) {
  const [lesson, setLesson] = useState<Lesson | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    setLesson(null);
    setError('');
    hactu8Api.lesson(skillId, track)
      .then((value) => { if (live) setLesson(value); })
      .catch((err: Error) => { if (live) setError(err.message); });
    return () => { live = false; };
  }, [skillId, track]);

  if (error) return <div className="panel empty-state"><h2>No lesson</h2><p>{error}</p></div>;
  if (!lesson) return <div className="panel empty-state"><p>Loading lesson...</p></div>;
  return (
    <article className="panel lesson">
      <h2>{lesson.title || `${lesson.owasp} ${lesson.risk}`}</h2>
      {Object.entries(lesson.sections).map(([title, text]) => (
        <section key={title} className="lesson-section">
          <h3>{title}</h3>
          <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeSanitize]}
            components={{ a: LessonLink, img: lessonPicture(skillId) }}>{text}</ReactMarkdown>
        </section>
      ))}
    </article>
  );
}
