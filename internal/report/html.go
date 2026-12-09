package report

import (
	"html/template"
	"io"

	"github.com/itskirbover/modelwarden/internal/model"
)

var htmlReportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ModelWarden Security Report</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #38bdf8; --safe: #22c55e;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
  header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 1.5rem; }
  .meta { color: var(--muted); font-size: 0.9rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; margin-bottom: 26px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .stat .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .stat .val { font-size: 1.7rem; font-weight: 700; margin-top: 4px; }
  .artifact { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 18px; }
  .art-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
  .art-title { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 1rem; font-weight: 600; word-break: break-all; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em; }
  .CRITICAL { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }
  .HIGH { background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid var(--high); }
  .MEDIUM { background: rgba(234,179,8,.2); color: #fde047; border: 1px solid var(--med); }
  .LOW { background: rgba(56,189,248,.2); color: #7dd3fc; border: 1px solid var(--low); }
  .INFO { background: rgba(148,163,184,.2); color: #cbd5e1; border: 1px solid var(--muted); }
  .SAFE { background: rgba(34,197,94,.2); color: #86efac; border: 1px solid var(--safe); }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.88rem; }
  th, td { text-align: left; padding: 8px 10px; border-top: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
  code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.83rem; color: #cbd5e1; background: rgba(15,23,42,.7); padding: 2px 5px; border-radius: 4px; }
  .filter-bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }
  .filter-btn { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; cursor: pointer; font-size: 0.85rem; }
  .filter-btn.active { border-color: #38bdf8; background: rgba(56,189,248,.15); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ModelWarden Security Report</h1>
      <div class="meta">Offline ML Model &amp; Artifact Security Scanner v{{.ToolVersion}}</div>
    </div>
    <div class="meta">Generated {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}}</div>
  </header>

  <section class="grid">
    <div class="stat"><div class="label">Artifacts Scanned</div><div class="val">{{.Summary.TotalArtifacts}}</div></div>
    <div class="stat"><div class="label">Total Findings</div><div class="val">{{.Summary.TotalFindings}}</div></div>
    <div class="stat"><div class="label">Highest Risk</div><div class="val">{{.Summary.HighestRisk}}/100</div></div>
    <div class="stat"><div class="label">Critical</div><div class="val" style="color:var(--crit)">{{index .Summary.BySeverity "CRITICAL"}}</div></div>
    <div class="stat"><div class="label">High</div><div class="val" style="color:var(--high)">{{index .Summary.BySeverity "HIGH"}}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="val" style="color:var(--med)">{{index .Summary.BySeverity "MEDIUM"}}</div></div>
  </section>

  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterRating('ALL', this)">All Artifacts</button>
    <button class="filter-btn" onclick="filterRating('CRITICAL', this)">Critical</button>
    <button class="filter-btn" onclick="filterRating('HIGH', this)">High</button>
    <button class="filter-btn" onclick="filterRating('MEDIUM', this)">Medium</button>
    <button class="filter-btn" onclick="filterRating('SAFE', this)">Safe</button>
  </div>

  {{range .Artifacts}}
  <article class="artifact" data-rating="{{.Risk.Rating}}">
    <div class="art-head">
      <div class="art-title">{{.Path}}</div>
      <div>
        <span class="badge {{.Risk.Rating}}">{{.Risk.Rating}} {{.Risk.Score}}/100</span>
      </div>
    </div>
    <div class="meta">Format: <code>{{.Format}}</code> &middot; Size: {{.SizeBytes}} bytes &middot; SHA-256: <code>{{.SHA256}}</code></div>

    {{if .Findings}}
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Issue &amp; Evidence</th><th>Recommendation</th></tr></thead>
      <tbody>
      {{range .Findings}}
        <tr>
          <td><span class="badge {{.Severity}}">{{.Severity}}</span></td>
          <td><code>{{.RuleID}}</code>{{if .CWE}}<br><span class="meta">{{.CWE}}</span>{{end}}</td>
          <td>
            <strong>{{.Title}}</strong><br>
            <span class="meta">{{.Location}}</span>
            {{if .Evidence}}<br><code>{{.Evidence}}</code>{{end}}
          </td>
          <td>{{.Recommendation}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{else}}
      <p class="meta" style="margin-top:10px;">No security or tensor integrity anomalies detected.</p>
    {{end}}

    {{if .Tensors}}
    <details style="margin-top:12px;">
      <summary class="meta" style="cursor:pointer;">Tensor Weight Statistics ({{len .Tensors}} tensor(s))</summary>
      <table>
        <thead><tr><th>Tensor</th><th>DType</th><th>Elements</th><th>Mean</th><th>StdDev</th><th>Max |Z|</th><th>Kurtosis</th><th>NaN/Inf</th></tr></thead>
        <tbody>
        {{range .Tensors}}
          <tr>
            <td><code>{{.Name}}</code></td>
            <td>{{.DType}}</td>
            <td>{{.TotalElements}}</td>
            <td>{{printf "%.4g" .Mean}}</td>
            <td>{{printf "%.4g" .StdDev}}</td>
            <td>{{printf "%.2f" .MaxAbsZScore}}</td>
            <td>{{printf "%.1f" .Kurtosis}}</td>
            <td>{{.NaNCount}}/{{.InfCount}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </details>
    {{end}}
  </article>
  {{end}}
</div>
<script>
function filterRating(rating, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.artifact').forEach(el => {
    el.style.display = (rating === 'ALL' || el.dataset.rating === rating) ? '' : 'none';
  });
}
</script>
</body>
</html>
`))

// WriteHTML renders a self-contained, offline interactive HTML report requiring no server.
func WriteHTML(w io.Writer, rep model.ScanReport) error {
	return htmlReportTmpl.Execute(w, rep)
}
