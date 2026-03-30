"""Multi-format report generator for compliance scan results."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from src.models import CheckStatus, ComplianceReport, Severity


class ReportGenerator:
    """Generates compliance reports in JSON, HTML, and CSV formats."""

    def __init__(self, report: ComplianceReport) -> None:
        self.report = report

    def generate(self, fmt: str) -> str:
        generators = {
            "json": self.to_json,
            "html": self.to_html,
            "csv": self.to_csv,
        }
        generator = generators.get(fmt.lower())
        if generator is None:
            raise ValueError(f"Unsupported format '{fmt}'. Choose from: {', '.join(generators)}")
        return generator()

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    def to_json(self) -> str:
        data = json.loads(self.report.model_dump_json())
        return json.dumps(data, indent=2, default=str)

    # ------------------------------------------------------------------
    # CSV
    # ------------------------------------------------------------------

    def to_csv(self) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Check ID", "Title", "Status", "Severity",
            "Description", "Remediation",
            "ISO 27001 Control", "NIST Control",
            "Affected Resources",
        ])
        for r in self.report.results:
            resources = "; ".join(
                f"{ar.resource_type}:{ar.resource_id}" for ar in r.affected_resources
            )
            writer.writerow([
                r.check_id, r.title, r.status.value, r.severity.value,
                r.description, r.remediation,
                r.iso27001_control or "", r.nist_control or "",
                resources,
            ])
        return output.getvalue()

    # ------------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------------

    def to_html(self) -> str:
        r = self.report
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        status_order = [CheckStatus.FAIL, CheckStatus.ERROR, CheckStatus.WARNING, CheckStatus.PASS]

        heat_map = self._build_heat_map(severity_order, status_order)
        findings_rows = self._build_findings_rows()
        score_color = self._score_color(r.compliance_score)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cloud Compliance Report — {now}</title>
<style>
  :root {{
    --pass: #22c55e; --fail: #ef4444; --warn: #f59e0b; --error: #8b5cf6;
    --bg: #0f172a; --surface: #1e293b; --text: #e2e8f0; --muted: #94a3b8;
    --border: #334155;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 2rem; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ font-size: 1.8rem; margin-bottom: 0.25rem; }}
  h2 {{ font-size: 1.3rem; margin: 2rem 0 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 2rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .card {{ background: var(--surface); border-radius: 12px; padding: 1.25rem; text-align: center; }}
  .card .num {{ font-size: 2.4rem; font-weight: 700; }}
  .card .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .score {{ color: {score_color}; }}
  .pass {{ color: var(--pass); }} .fail {{ color: var(--fail); }} .warn {{ color: var(--warn); }} .err {{ color: var(--error); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{ background: var(--surface); text-align: left; padding: 0.75rem; font-weight: 600; position: sticky; top: 0; }}
  td {{ padding: 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:hover td {{ background: rgba(255,255,255,0.03); }}
  .badge {{ display: inline-block; padding: 0.15rem 0.6rem; border-radius: 9999px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase; }}
  .badge-pass {{ background: rgba(34,197,94,0.15); color: var(--pass); }}
  .badge-fail {{ background: rgba(239,68,68,0.15); color: var(--fail); }}
  .badge-error {{ background: rgba(139,92,246,0.15); color: var(--error); }}
  .badge-warning {{ background: rgba(245,158,11,0.15); color: var(--warn); }}
  .badge-critical {{ background: rgba(239,68,68,0.15); color: var(--fail); }}
  .badge-high {{ background: rgba(249,115,22,0.15); color: #f97316; }}
  .badge-medium {{ background: rgba(245,158,11,0.15); color: var(--warn); }}
  .badge-low {{ background: rgba(59,130,246,0.15); color: #3b82f6; }}
  .heat {{ display: grid; grid-template-columns: 120px repeat({len(status_order)}, 1fr); gap: 2px; margin-bottom: 2rem; }}
  .heat-cell {{ background: var(--surface); padding: 0.6rem; text-align: center; border-radius: 4px; font-size: 0.8rem; }}
  .heat-header {{ font-weight: 600; background: transparent; color: var(--muted); font-size: 0.75rem; }}
  .heat-label {{ font-weight: 600; text-align: right; padding-right: 0.5rem; display: flex; align-items: center; justify-content: flex-end; }}
  .heat-hot {{ background: rgba(239,68,68,0.25); color: var(--fail); font-weight: 700; }}
  .remediation {{ background: var(--surface); border-radius: 8px; padding: 1rem; margin-top: 0.5rem; font-size: 0.8rem; }}
  .remediation code {{ background: rgba(255,255,255,0.08); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.75rem; }}
  .resources {{ font-size: 0.75rem; color: var(--muted); }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.75rem; margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border); }}
</style>
</head>
<body>
<div class="container">

<h1>Cloud Compliance Report</h1>
<p class="meta">
  Generated: {now} &nbsp;|&nbsp;
  Account: {r.aws_account_id or 'N/A'} &nbsp;|&nbsp;
  Region: {r.aws_region or 'N/A'} &nbsp;|&nbsp;
  Frameworks: {', '.join(r.frameworks) or 'All'}
</p>

<h2>Executive Summary</h2>
<div class="cards">
  <div class="card"><div class="num score">{r.compliance_score}%</div><div class="label">Compliance Score</div></div>
  <div class="card"><div class="num">{r.total_checks}</div><div class="label">Total Checks</div></div>
  <div class="card"><div class="num pass">{r.passed_checks}</div><div class="label">Passed</div></div>
  <div class="card"><div class="num fail">{r.failed_checks}</div><div class="label">Failed</div></div>
  <div class="card"><div class="num err">{r.error_checks}</div><div class="label">Errors</div></div>
</div>

<h2>Risk Heat Map</h2>
<div class="heat">
  <div class="heat-cell heat-header"></div>
  {"".join(f'<div class="heat-cell heat-header">{s.value}</div>' for s in status_order)}
  {heat_map}
</div>

<h2>Detailed Findings</h2>
<table>
<thead>
<tr><th>ID</th><th>Title</th><th>Status</th><th>Severity</th><th>Description</th><th>ISO 27001</th><th>NIST CSF</th></tr>
</thead>
<tbody>
{findings_rows}
</tbody>
</table>

<h2>Remediation Recommendations</h2>
{self._build_remediation_section()}

<footer>
  Cloud Compliance Checker &copy; {datetime.now(timezone.utc).year} Javier Colladon — Security Consultant
</footer>

</div>
</body>
</html>"""

    def _build_heat_map(self, severity_order: list[Severity], status_order: list[CheckStatus]) -> str:
        counts: dict[tuple[str, str], int] = {}
        for result in self.report.results:
            key = (result.severity.value, result.status.value)
            counts[key] = counts.get(key, 0) + 1

        rows = []
        for sev in severity_order:
            rows.append(f'<div class="heat-cell heat-label">{sev.value}</div>')
            for st in status_order:
                count = counts.get((sev.value, st.value), 0)
                hot = ' heat-hot' if count > 0 and st in (CheckStatus.FAIL, CheckStatus.ERROR) else ''
                rows.append(f'<div class="heat-cell{hot}">{count}</div>')
        return "\n".join(rows)

    def _build_findings_rows(self) -> str:
        rows = []
        sorted_results = sorted(
            self.report.results,
            key=lambda x: (
                x.status != CheckStatus.FAIL,
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(x.severity.value)
                if x.severity.value in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] else 99,
            ),
        )
        for r in sorted_results:
            status_cls = r.status.value.lower()
            sev_cls = r.severity.value.lower()
            resources_html = ""
            if r.affected_resources:
                res_items = ", ".join(f"{a.resource_id}" for a in r.affected_resources[:5])
                extra = f" (+{len(r.affected_resources) - 5} more)" if len(r.affected_resources) > 5 else ""
                resources_html = f'<div class="resources">{res_items}{extra}</div>'
            rows.append(
                f"<tr>"
                f"<td>{r.check_id}</td>"
                f"<td>{r.title}</td>"
                f'<td><span class="badge badge-{status_cls}">{r.status.value}</span></td>'
                f'<td><span class="badge badge-{sev_cls}">{r.severity.value}</span></td>'
                f"<td>{r.description}{resources_html}</td>"
                f"<td>{r.iso27001_control or '—'}</td>"
                f"<td>{r.nist_control or '—'}</td>"
                f"</tr>"
            )
        return "\n".join(rows)

    def _build_remediation_section(self) -> str:
        failed = [r for r in self.report.results if r.status in (CheckStatus.FAIL, CheckStatus.ERROR)]
        if not failed:
            return '<p style="color:var(--pass);">All checks passed. No remediation needed.</p>'

        items = []
        for r in failed:
            steps_html = ""
            if r.remediation_steps:
                step_items = []
                for s in r.remediation_steps:
                    cmd = f"<br><code>{s.cli_command}</code>" if s.cli_command else ""
                    step_items.append(f"<li>{s.description}{cmd}</li>")
                steps_html = "<ol>" + "".join(step_items) + "</ol>"
            items.append(
                f'<div class="remediation">'
                f'<strong>{r.check_id} — {r.title}</strong> '
                f'<span class="badge badge-{r.severity.value.lower()}">{r.severity.value}</span>'
                f"<p>{r.remediation}</p>"
                f"{steps_html}"
                f"</div>"
            )
        return "\n".join(items)

    @staticmethod
    def _score_color(score: float) -> str:
        if score >= 80:
            return "var(--pass)"
        if score >= 60:
            return "var(--warn)"
        return "var(--fail)"


def save_report(content: str, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
