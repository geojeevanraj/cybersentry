import { CoverageReport } from '../api/client';

interface Props {
  report: CoverageReport;
}

export function CoverageDashboard({ report }: Props) {
  return (
    <div className="panel">
      <h2>Detection Coverage &amp; Correlation Impact</h2>
      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">T1110 Brute Force</div>
          <div className="kpi-value">{((report.coverage_T1110 ?? 0) * 100).toFixed(0)}%</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">T1021 Lateral Movement</div>
          <div className="kpi-value">{((report.coverage_T1021 ?? 0) * 100).toFixed(0)}%</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Noise Reduction</div>
          <div className="kpi-value">{report.noise_reduction_pct.toFixed(1)}%</div>
          <div className="muted">{report.raw_alerts} alerts &rarr; {report.stories_created} stories</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Intel-Enriched Stories</div>
          <div className="kpi-value">{report.intel_enriched_stories}</div>
        </div>
      </div>
    </div>
  );
}
