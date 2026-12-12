export interface IntelHit {
  entity: string;
  kind: string;
  indicator: string;
  source: string;
  confidence: number;
  matched_at: string;
}

export interface StorySummary {
  id: string;
  story_key: string;
  title: string;
  severity: number;
  phase_map: Record<string, string[]>;
  techniques: string[];
  entities: string[];
  intel_hits: IntelHit[];
  alert_count: number;
  status: string;
  opened_at: string;
}

export interface TimelineAlert {
  event_ref: string;
  step: number;
  src_user: string;
  src_comp: string;
  dst_comp: string;
  score: number;
  techniques: string[];
  rules: string[];
}

export interface StoryDetail extends StorySummary {
  timeline: TimelineAlert[];
}

export interface CoverageReport {
  raw_alerts: number;
  stories_created: number;
  noise_reduction_pct: number;
  intel_enriched_stories: number;
  scenarios_total: number;
  scenarios_detected: number;
  coverage_T1110?: number;
  coverage_T1021?: number;
}

const API_BASE = import.meta.env.VITE_API_URL ?? '';

export async function fetchStories(): Promise<StorySummary[]> {
  const res = await fetch(`${API_BASE}/api/v1/stories`);
  if (!res.ok) throw new Error('Failed to load stories');
  const data = await res.json();
  return data.stories;
}

export async function fetchStory(id: string): Promise<StoryDetail> {
  const res = await fetch(`${API_BASE}/api/v1/stories/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error('Failed to load story');
  return res.json();
}

export async function fetchCoverage(): Promise<CoverageReport> {
  const res = await fetch(`${API_BASE}/api/v1/coverage`);
  if (!res.ok) throw new Error('Failed to load coverage');
  return res.json();
}
