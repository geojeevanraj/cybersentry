import { useEffect, useState } from 'react';
import {
  CoverageReport,
  StoryDetail,
  StorySummary,
  fetchCoverage,
  fetchStories,
  fetchStory,
} from './api/client';
import { StoryQueue } from './pages/StoryQueue';
import { StoryWorkspace } from './pages/StoryWorkspace';
import { CoverageDashboard } from './pages/CoverageDashboard';

export function App() {
  const [tab, setTab] = useState<'queue' | 'coverage'>('queue');
  const [stories, setStories] = useState<StorySummary[]>([]);
  const [selected, setSelected] = useState<StoryDetail | null>(null);
  const [coverage, setCoverage] = useState<CoverageReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchStories().then(setStories).catch((e) => setError(e.message));
    fetchCoverage().then(setCoverage).catch(() => {});
  }, []);

  const openStory = async (id: string) => {
    try {
      const detail = await fetchStory(id);
      setSelected(detail);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Failed to load story');
    }
  };

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <strong>CyberSentry</strong> <span className="muted">SOC Console v1 (M4)</span>
        </div>
        <nav className="nav">
          <button className={tab === 'queue' ? 'nav-btn active' : 'nav-btn'} onClick={() => { setTab('queue'); setSelected(null); }}>
            Story Queue
          </button>
          <button className={tab === 'coverage' ? 'nav-btn active' : 'nav-btn'} onClick={() => { setTab('coverage'); setSelected(null); }}>
            Coverage Report
          </button>
        </nav>
      </header>

      <main className="main">
        {error && <div className="error">{error}</div>}
        {tab === 'coverage' && coverage && <CoverageDashboard report={coverage} />}
        {tab === 'queue' && !selected && <StoryQueue stories={stories} onSelect={openStory} />}
        {tab === 'queue' && selected && <StoryWorkspace story={selected} onBack={() => setSelected(null)} />}
      </main>
    </div>
  );
}

export default App;
