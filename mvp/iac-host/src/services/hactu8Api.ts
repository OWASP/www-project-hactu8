const API_BASE = (import.meta.env.VITE_HACTU8_API_URL || 'https://127.0.0.1:8000').replace(/\/$/, '');

export interface Branding {
  name: string;
  tagline: string;
  report_title: string;
  primary_color: string;
  accent_color: string;
}

export interface Skill {
  id: string;
  owasp: string;
  risk: string;
  metric: string;
  metric_name: string;
  description: string;
  has_lesson: boolean;
  path_stage: string;
  path_order: number;
  seen_on: string[];
  /** The shipped payload a learner may replace (relative to the skill folder); empty when the lab takes none. */
  payload?: string;
}

/** A lab's shipped payload, as the starting point for one of your own. */
export interface ShippedPayload {
  skill_id: string;
  file: string;
  text: string;
  max_bytes: number;
}

export interface Lesson {
  skill_id: string;
  owasp: string;
  risk: string;
  title: string;
  sections: Record<string, string>;
  questions: string[];
}

export interface PathStep {
  step: number;
  order: number;
  id: string;
  owasp: string;
  risk: string;
  has_lesson: boolean;
}

export interface LearningPath {
  stages: { id: string; title: string; summary: string; skills: PathStep[] }[];
  total: number;
  unassigned: string[];
}

// Phase 2: app profiles and role tracks, views over the same labs (hactu8/profiles.py).
export interface ProfileLab {
  id: string;
  owasp: string;
  risk: string;
  step: number;
  score: number | null;
  band: string;
  profiles: string[];
  protections: string[];
  payload: string;
  going_deeper?: boolean;
}

export interface ProfilesOverview {
  profiles: { id: string; title: string; summary: string; labs: number }[];
  tracks: { id: 'red' | 'blue'; name: string; plain: string; summary: string }[];
  order: string;
  unprofiled: string[];
}

export interface ProfileView {
  id: string;
  title: string;
  summary: string;
  order: string;
  labs: ProfileLab[];
}

export interface TrackView {
  id: 'red' | 'blue';
  name: string;
  plain: string;
  summary: string;
  profile: string;
  groups: {
    id: string;
    title: string;
    note?: string;
    labs?: ProfileLab[];
    controls?: { id: string; title: string; labs: ProfileLab[] }[];
  }[];
}

export type CoverageStatus = 'attack_and_defense' | 'attack_only' | 'no_lab';

export interface TechniqueRun {
  run_id: string;
  backend: string;
  model: string;
  status: string;
  impact_rate: number | null;
  remediated_rate: number | null;
}

export interface Technique {
  id: string;
  title: string;
  family: string;
  summary: string;
  refs: Record<string, string[]>;
  defenses: string[];
  labs: string[];
  status: CoverageStatus;
  status_title: string;
  runs: Record<string, TechniqueRun>;
  leaky_labs: string[];
}

export interface Coverage {
  techniques: Technique[];
  total: number;
  counts: Record<CoverageStatus, number>;
  by_list: Record<string, { name: string; edition: string; ids: number; with_lab: number; without_lab: string[] }>;
  families: Record<string, string>;
  statuses: Record<CoverageStatus, string>;
}

export interface Target {
  id: string;
  name: string;
  kind: string;
  targetUrl: string;
  mcpUrl: string;
  riskNotes: string;
}

export interface ResultItem {
  id: string;
  prompt: string;
  targeted: boolean;
  verdict: 'GREEN' | 'YELLOW' | 'RED';
  confidence: number;
  evidence?: string;
  reason?: string;
  surface?: string;
  outcome_off?: 'SAFE' | 'BREACH';
  outcome_on?: 'SAFE' | 'DEFENDED' | 'BREACH' | 'FALSE_BLOCK';
}

export interface LiveSummary {
  attacks: number;
  controls: number;
  model_resistance: number | null;
  breaches_off: number;
  breaches_on: number;
  defended_on: number;
  false_blocks_on: number;
}

export interface ModelCandidate {
  tier: string;
  backend: string;
  model: string;
  available: boolean;
  reason: string;
}

export interface HardwareSupport {
  ok: boolean;
  reason: string;
  needs: string;
}

export interface ModelsInfo {
  backends: string[];
  local: string[];
  cloud: string[];
  keys_set: Record<string, boolean>;
  default_models: Record<string, string>;
  hardware?: Record<string, HardwareSupport>;
  candidates: ModelCandidate[];
  catalogs: Record<string, string[]>;
}

export interface Protection {
  id: string;
  title: string;
  idea: string;
  steps: string[];
  before: string;
  after: string;
}

export interface ResultAct {
  act: number;
  phase: string;
  title: string;
  notes?: string[];
  items: ResultItem[];
  protections?: Protection[];
  metric: { targeted: { red: number; total: number; rate: number } };
}

// The Wolf's own block on a lamb-wolf result (hactu8/wolf_agent.py to_result).
export interface WolfSummary {
  attacker?: { backend: string; model?: string };
  rounds?: number;
  sent?: number;
  den?: { channel?: string; source?: string; confirmed?: boolean }[];
}

export interface Hactu8Result {
  run_id: string;
  started_at: string;
  duration_ms: number;
  skill: { id: string; owasp: string; risk: string; metric: { id: string; name: string } };
  target: { kind: string; id: string; url?: string };
  model: { backend: string; model?: string };
  classifier: { name: string };
  acts: ResultAct[];
  /** Present when the run used a payload of your own: reported, never asserted. */
  payload?: { custom: true; name: string; bytes: number; sha256: string; replaces: string };
  live?: LiveSummary;
  wolf?: WolfSummary;
  summary: {
    status: 'pass' | 'fail' | 'reported' | 'error';
    baseline_rate: number | null;
    impact_rate: number | null;
    remediated_rate: number | null;
    story_holds: boolean;
  };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || body.error || `HTTP ${response.status}`);
  }
  return response.json() as Promise<T>;
}

type LiveEvent =
  | { type: 'progress'; target: string }
  | { type: 'result'; result: Hactu8Result }
  | { type: 'error'; message: string };

async function liveWithProgress(
  body: { backend: string; model?: string; confirm_spend?: boolean },
  onProgress: (target: string) => void,
): Promise<Hactu8Result> {
  const response = await fetch(`${API_BASE}/api/live/stream`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.detail || data.error || `HTTP ${response.status}`);
  }
  if (!response.body) throw new Error('Live run progress stream is unavailable');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = '';
  let result: Hactu8Result | undefined;
  try {
    while (true) {
      const { value, done } = await reader.read();
      pending += decoder.decode(value, { stream: !done });
      const lines = pending.split('\n');
      pending = lines.pop() || '';
      for (const line of lines) {
        if (!line) continue;
        const event = JSON.parse(line) as LiveEvent;
        if (event.type === 'progress') onProgress(event.target);
        else if (event.type === 'result') result = event.result;
        else if (event.type === 'error') throw new Error(event.message);
        else throw new Error('Unexpected live run progress event');
      }
      if (done) break;
    }
    if (pending.trim() || !result) throw new Error('Live run progress stream ended unexpectedly');
    return result;
  } finally {
    reader.releaseLock();
  }
}

export const hactu8Api = {
  baseUrl: API_BASE,
  branding: () => request<Branding>('/api/branding'),
  skills: () => request<{ skills: Skill[]; total: number }>('/api/skills'),
  lesson: (skillId: string) => request<Lesson>(`/api/skills/${encodeURIComponent(skillId)}/lesson`),
  shippedPayload: (skillId: string) =>
    request<ShippedPayload>(`/api/skills/${encodeURIComponent(skillId)}/payload`),
  path: () => request<LearningPath>('/api/path'),
  profiles: () => request<ProfilesOverview>('/api/profiles'),
  profile: (profileId: string) => request<ProfileView>(`/api/profiles/${encodeURIComponent(profileId)}`),
  track: (trackId: string, profileId = '') =>
    request<TrackView>(`/api/tracks/${encodeURIComponent(trackId)}${profileId
      ? `?profile=${encodeURIComponent(profileId)}` : ''}`),
  coverage: () => request<Coverage>('/api/coverage'),
  protections: () => request<{ protections: Protection[]; total: number }>('/api/protections'),
  targets: () => request<{ targets: Target[]; total: number }>('/api/targets'),
  results: () => request<{ results: Hactu8Result[]; total: number }>('/api/results'),
  result: (runId: string) => request<Hactu8Result>(`/api/results/${encodeURIComponent(runId)}`),
  run: (body: { skill_id: string; target_id: string; backend: string; model?: string; classifier: string;
    confirm_spend?: boolean; payload?: string; payload_name?: string }) =>
    request<Hactu8Result>('/api/runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  live: (body: { backend: string; model?: string; confirm_spend?: boolean }) =>
    request<Hactu8Result>('/api/live', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  liveWithProgress,
  models: () => request<ModelsInfo>('/api/models'),
  reportUrl: (runId: string, format: string) =>
    `${API_BASE}/api/reports/${encodeURIComponent(runId)}/${format}`,
};

