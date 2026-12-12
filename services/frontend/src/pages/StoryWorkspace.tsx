import { StoryDetail } from '../api/client';

interface Props {
  story: StoryDetail;
  onBack: () => void;
}

export function StoryWorkspace({ story, onBack }: Props) {
  return (
    <div className="workspace">
      <button className="btn" onClick={onBack}>&larr; Back to Story Queue</button>

      <div className="panel">
        <div className="panel-header">
          <div>
            <h2>{story.title}</h2>
            <span className="muted mono">{story.story_key}</span>
          </div>
          <span className="badge critical">Severity {story.severity.toFixed(1)}</span>
        </div>

        <div className="grid-2">
          <div>
            <h3>ATT&amp;CK Kill-Chain Phases</h3>
            <div className="chips">
              {Object.entries(story.phase_map).map(([phase, techs]) => (
                <div key={phase} className="phase-card">
                  <div className="phase-name">{phase}</div>
                  <div className="mono">{techs.join(', ')}</div>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h3>Linked Entities ({story.entities.length})</h3>
            <div className="chips">
              {story.entities.map((e) => (
                <span key={e} className="chip mono">{e}</span>
              ))}
            </div>
          </div>
        </div>

        {story.intel_hits.length > 0 && (
          <div className="intel-box">
            <h3>Threat-Intel Enrichment</h3>
            {story.intel_hits.map((h, i) => (
              <div key={i} className="intel-row">
                <span className="badge intel">{h.kind}</span>
                <span className="mono">{h.entity}</span>
                <span>matched <strong>{h.indicator}</strong></span>
                <span className="muted">({h.source}, conf {h.confidence})</span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="panel">
        <h3>Ordered Event Timeline ({story.timeline.length} alerts)</h3>
        <table className="table">
          <thead>
            <tr>
              <th>Step</th>
              <th>Event Ref</th>
              <th>User</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Fused Score</th>
              <th>Co-firing Rules</th>
            </tr>
          </thead>
          <tbody>
            {story.timeline.map((a) => (
              <tr key={a.event_ref}>
                <td className="mono">{a.step}</td>
                <td className="mono">{a.event_ref}</td>
                <td className="mono">{a.src_user}</td>
                <td className="mono">{a.src_comp}</td>
                <td className="mono">{a.dst_comp}</td>
                <td>{a.score.toFixed(4)}</td>
                <td className="mono">{a.rules.length ? a.rules.join(', ') : 'sequence/baseline'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
