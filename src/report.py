"""HTML report generator — builds a styled security report from audit results."""

import html
import logging
from datetime import datetime
from pathlib import Path
from string import Template

logger = logging.getLogger("llm_auditor")

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


def _severity_class(severity: str) -> str:
    return f"sev-{severity.lower()}"


def _build_service_block(result: dict) -> str:
    """Build the HTML for a single service's findings."""
    host = html.escape(result["host"])
    port = result["port"]
    platform = html.escape(result["platform"])
    findings = result["findings"]

    if not findings:
        rows = '<tr><td colspan="4" style="text-align:center;color:#94a3b8;">No issues detected — this service passed all checks.</td></tr>'
    else:
        rows = ""
        for f in findings:
            sev = html.escape(f["severity"])
            sev_cls = _severity_class(sev)
            title = html.escape(f["title"])
            desc = html.escape(f["description"])
            rec = html.escape(f["recommendation"])
            rows += (
                f'<tr>'
                f'<td class="sev {sev_cls}">{sev}</td>'
                f'<td><strong>{title}</strong><br>{desc}</td>'
                f'</tr>'
                f'<tr><td></td><td><div class="recommendation">'
                f'<strong>Recommendation:</strong> {rec}</div></td></tr>'
            )

    return (
        f'<div class="service-block">'
        f'<div class="service-header">{platform} &mdash; {host}:{port}</div>'
        f'<table><thead><tr><th style="width:100px">Severity</th>'
        f'<th>Details</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></div>'
    )


def _build_no_findings_block() -> str:
    return (
        '<div class="no-findings">'
        '&#9989; <strong>No exposed LLM services were detected.</strong><br>'
        'No security issues to report. Your network looks clean!'
        '</div>'
    )


def _build_local_detection_block(local_detection: dict) -> str:
    """Build an HTML section for local machine detection results."""
    findings = local_detection["findings"]
    summary = local_detection["summary"]
    dormant = local_detection["dormant"]

    if not findings:
        return ""

    rows = ""
    status_icons = {
        "running": "&#9654;",     # play
        "dormant": "&#9632;",     # stop
        "configured": "&#9881;",  # gear
        "container": "&#128230;", # package
    }

    for f in findings:
        status = html.escape(f.get("status", "unknown"))
        platform = html.escape(f.get("platform", "Unknown"))
        method = html.escape(f.get("method", ""))
        detail = html.escape(f.get("detail", ""))
        port = f.get("port", "")
        port_str = f":{port}" if port else ""
        icon = status_icons.get(status, "?")

        status_cls = f"local-{status}"
        rows += (
            f'<tr class="{status_cls}">'
            f'<td>{icon} {status.upper()}</td>'
            f'<td><strong>{platform}{port_str}</strong></td>'
            f'<td>{method}</td>'
            f'<td>{detail}</td>'
            f'</tr>'
        )

    psutil_note = ""
    if not summary.get("psutil_available"):
        psutil_note = (
            '<p style="color:#f59e0b;"><em>Note: psutil not installed '
            '-- process/port detection was limited. Install with: '
            'pip install psutil</em></p>'
        )

    return (
        f'<div class="service-block">'
        f'<div class="service-header">Local Machine Deep-Scan</div>'
        f'{psutil_note}'
        f'<div style="margin:0.5em 1em;color:#94a3b8;">'
        f'Running: {summary["running"]} | '
        f'Dormant: {summary["dormant"]} | '
        f'Configured: {summary["configured"]} | '
        f'Container: {summary["container"]}</div>'
        f'<table><thead><tr>'
        f'<th style="width:110px">Status</th>'
        f'<th style="width:150px">Platform</th>'
        f'<th style="width:130px">Method</th>'
        f'<th>Details</th>'
        f'</tr></thead><tbody>{rows}</tbody></table></div>'
    )


def generate_report(
    audit_results: list[dict],
    scan_target: str,
    hosts_scanned: int,
    scan_duration: str,
    local_detection: dict | None = None,
) -> str:
    """Generate an HTML report and save it to the reports/ directory.

    Returns the absolute path to the generated report file.
    """
    reports_dir = Path(__file__).resolve().parent.parent / "reports"
    reports_dir.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = reports_dir / f"report_{timestamp}.html"

    # Load template
    template_file = TEMPLATE_DIR / "report_template.html"
    template_text = template_file.read_text(encoding="utf-8")
    template = Template(template_text)

    # Collect severity counts
    all_findings = [f for r in audit_results for f in r["findings"]]
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = f["severity"]
        if sev in counts:
            counts[sev] += 1

    # Build service blocks
    if audit_results:
        service_blocks = "\n".join(_build_service_block(r) for r in audit_results)
    else:
        service_blocks = _build_no_findings_block()

    # Build local detection section
    local_detection_block = ""
    if local_detection:
        local_detection_block = _build_local_detection_block(local_detection)

    # Populate template
    report_html = template.safe_substitute(
        scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        scan_target=html.escape(scan_target),
        hosts_scanned=str(hosts_scanned),
        services_found=str(len(audit_results)),
        scan_duration=html.escape(scan_duration),
        total_findings=str(len(all_findings)),
        count_critical=str(counts["CRITICAL"]),
        count_high=str(counts["HIGH"]),
        count_medium=str(counts["MEDIUM"]),
        count_low=str(counts["LOW"]),
        service_blocks=service_blocks,
        local_detection_block=local_detection_block,
    )

    report_path.write_text(report_html, encoding="utf-8")
    logger.info("HTML report saved to: %s", report_path)
    return str(report_path)
