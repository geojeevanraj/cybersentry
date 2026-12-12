import { StorySummary } from '../api/client';

interface Props {
  stories: StorySummary[];
  onSelect: (id: string) => void;
}

function sevBadge(sev: number) {
  if (sev >= 75) return 'badge critical';
  if (sev >= 55) return 'badge high';
  return 'badge medium';
}

export function StoryQueue({ stories, onSelect }: Props) {
  return (
    <div className="panel">
      <div className="panel-header">
        <h2>Story Queue ({stories.length})</h2>
        <span className="muted">Sorted by severity &bull; Click a story to investigate</span>
      </div>
      <table className="table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Story</th>
            <th>Kill-Chain Phases</th>
            <th>Techniques</th>
            <th>Alerts</th>
            <th>Intel</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {stories.map((s) => (
            <tr key={s.id} className="clickable" onClick={() => onSelect(s.id)}>
              <td><span className={sevBadge(s.severity)}>{s.severity.toFixed(1)}</span></td>
              <td>
                <div className="story-title">{s.title}</div>
                <div className="muted mono">{s.story_key}</div>
              </td>
              <td>{Object.keys(s.phase_map).join(' → ')}</td>
              <td className="mono">{s.techniques.join(', ')}</td>
              <td>{s.alert_count}</td>
              <td>{s.intel_hits.length > 0 ? <span className="badge intel">{s.intel_hits.length} hit</span> : '—'}</td>
              <td><span className="badge status">{s.status}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
