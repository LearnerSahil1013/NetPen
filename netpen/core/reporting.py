import json
from pathlib import Path
from datetime import datetime, timezone

ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
ANSI = {
    "CRITICAL": "\033[1;97;41m",  # white text on red background
    "HIGH": "\033[1;31;1m",       # bold red
    "MEDIUM": "\033[1;33;1m",     # bold yellow
    "LOW": "\033[1;34m",          # blue
    "INFO": "\033[1;90m",         # grey
    "RESET": "\033[0m",
}
HTML_COLORS = {
    "CRITICAL": ("#7f1d1d", "#fee2e2"),
    "HIGH": ("#b91c1c", "#fee2e2"),
    "MEDIUM": ("#a16207", "#fef9c3"),
    "LOW": ("#1d4ed8", "#dbeafe"),
    "INFO": ("#475569", "#e2e8f0"),
}


def _ordered(findings):
    return sorted(findings, key=lambda x: (ORDER.get(str(x.get("severity", "INFO")).upper(), 99), str(x.get("port", "")), x.get("title", "")))


def _status(finding):
    explicit = str(finding.get("status", "")).upper()
    if explicit in {"CONFIRMED", "POTENTIAL", "INFORMATIONAL", "REVIEW"}:
        return explicit
    confidence = str(finding.get("confidence", "")).lower()
    # Negative phrases must be checked before the word "confirmed".
    if any(x in confidence for x in ("not confirmed", "unconfirmed", "not yet confirmed", "not established")):
        return "POTENTIAL"
    if "confirmed" in confidence or confidence.startswith("confirmed"):
        return "CONFIRMED"
    if any(word in confidence for word in ("potential", "candidate", "requires", "verify", "observed", "exposure")):
        return "POTENTIAL"
    if str(finding.get("severity", "INFO")).upper() == "INFO":
        return "INFORMATIONAL"
    return "REVIEW"


def _next_step(finding):
    explicit = finding.get("next_step")
    if explicit:
        return explicit
    recommendation = finding.get("recommendation", "")
    if recommendation:
        return recommendation
    return "Validate the observation manually and document the result."


def _counts(findings):
    return {severity: sum(1 for f in findings if str(f.get("severity", "INFO")).upper() == severity) for severity in ORDER}


def _status_counts(findings):
    statuses = ("CONFIRMED", "POTENTIAL", "INFORMATIONAL", "REVIEW")
    return {status: sum(1 for f in findings if _status(f) == status) for status in statuses}


def display_inventory(services):
    print("\n" + "=" * 100 + "\nSERVICE INVENTORY\n" + "=" * 100)
    print(f"{'PORT':<8}{'PROTO':<8}{'SERVICE':<18}VERSION / PRODUCT")
    print("-" * 100)
    for s in services:
        print(f"{s['port']:<8}{s['protocol']:<8}{s['service'][:16]:<18}{s['version']}")
    print("-" * 100 + f"\nOpen services: {len(services)}")


def display_findings(findings):
    print("\n" + "=" * 100 + "\nNETPEN | ASSESSMENT FINDINGS\n" + "=" * 100)
    ordered = _ordered(findings)
    if not ordered:
        print("No findings generated. This does not prove the target is secure.")
    for i, f in enumerate(ordered, 1):
        severity = str(f.get("severity", "INFO")).upper()
        color = ANSI.get(severity, ANSI["INFO"])
        port = f"TCP/{f['port']} " if f.get("port") else ""
        status = _status(f)
        print(f"\n{i:02d}. {color}[{severity}]{ANSI['RESET']} {port}{f.get('title', 'Finding')}")
        print(f"    Status     : {status}")
        evidence = str(f.get("evidence", "No evidence recorded")).strip()
        print(f"    Evidence   : {evidence[:900]}")
        print(f"    Next step  : {_next_step(f)}")
        if f.get("recommendation"):
            print(f"    Remediation: {f['recommendation']}")
    counts = _counts(ordered)
    statuses = _status_counts(ordered)
    print("\nSEVERITY SUMMARY")
    for severity in ORDER:
        print(f"  {ANSI[severity]}{severity:<8}{ANSI['RESET']}: {counts[severity]}")
    print(f"  {'TOTAL':<8}: {len(ordered)}")
    print("\nVALIDATION SUMMARY")
    for status, count in statuses.items():
        print(f"  {status:<14}: {count}")
    print("Note: severity is preliminary triage, not a CVSS score. A SearchSploit match is not confirmation of exploitability.")


def _html_report(version, target, report, ordered):
    import html as h
    counts = _counts(ordered)
    statuses = _status_counts(ordered)
    total = len(ordered)
    high_priority = [f for f in ordered if str(f.get("severity", "INFO")).upper() in ("CRITICAL", "HIGH")]
    summary_items = []
    for severity in ORDER:
        fg, bg = HTML_COLORS[severity]
        summary_items.append(f"<div class='metric' style='border-top:5px solid {fg}'><span>{severity}</span><strong>{counts[severity]}</strong></div>")

    parts = ["""<!doctype html><html lang='en'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'><title>NetPen Assessment Report</title>
<style>
:root{color-scheme:light}body{font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;background:#f5f7fb;color:#172033;margin:0}
main{max-width:1120px;margin:32px auto;padding:0 20px}.hero{background:#111827;color:#fff;padding:26px;border-radius:14px}
.hero h1{margin:0 0 6px}.muted{color:#64748b}.hero .muted{color:#cbd5e1}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px;margin:18px 0}
.metric{background:#fff;border-radius:10px;padding:14px;box-shadow:0 1px 4px #0000000c}.metric span{display:block;color:#64748b;font-size:12px;font-weight:700}.metric strong{font-size:28px}
.panel,.finding{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin:14px 0}.finding{border-left:7px solid var(--sev)}
.tag{display:inline-block;border-radius:6px;padding:3px 9px;font-size:12px;font-weight:800;background:var(--bg);color:var(--sev)}
.meta{display:flex;gap:10px;flex-wrap:wrap;color:#64748b;font-size:13px}.finding h3{margin:8px 0}.field{margin:10px 0}.field b{display:block;color:#475569;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;border:1px solid #e2e8f0;padding:12px;border-radius:8px;margin:6px 0}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}.controls input,.controls select{padding:10px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;font:inherit}
summary{cursor:pointer;color:#334155;font-weight:650}details{margin-top:10px}a{color:#2563eb}.priority li{margin:6px 0}
@media(max-width:600px){main{margin:14px auto}.hero{padding:18px}}
</style></head><body><main>"""]
    parts.append(f"<header class='hero'><h1>NetPen Assessment Report</h1><div class='muted'>Version {h.escape(str(version))} · Target {h.escape(target)} · {h.escape(report['scan_time_utc'])}</div></header>")
    parts.append("<h2>Assessment abstract</h2><section class='panel'><p>This summary gives a quick view of the detected security observations. Confirmed means the check directly demonstrated the stated condition; potential means further validation is required. Exploit database matches are research references, not proof of exploitability.</p>")
    parts.append(f"<p><b>{total}</b> findings across <b>{len(report['services'])}</b> detected services. Validation states: <b>{statuses['CONFIRMED']} confirmed</b>, <b>{statuses['POTENTIAL']} potential</b>, <b>{statuses['INFORMATIONAL']} informational</b>, and <b>{statuses['REVIEW']} review</b>.</p></section>")
    parts.append("<div class='metrics'>" + "".join(summary_items) + "</div>")
    parts.append("<section class='panel'><h2>Priority review</h2>")
    if high_priority:
        parts.append("<p>Start with these CRITICAL/HIGH-severity observations:</p><ol class='priority'>")
        for f in high_priority:
            parts.append(f"<li><b>{h.escape(str(f.get('severity','INFO')))}:</b> {h.escape(str(f.get('title','Finding')))} — {h.escape(_next_step(f))}</li>")
        parts.append("</ol>")
    else:
        parts.append("<p>No CRITICAL or HIGH-severity findings were assigned. Review potential and informational observations before concluding the target is secure.</p>")
    parts.append("</section><h2>Findings</h2><div class='controls'><input id='q' type='search' placeholder='Search title, port, evidence…' aria-label='Search findings'><select id='sev'><option value='ALL'>All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select><select id='state'><option value='ALL'>All validation states</option><option>CONFIRMED</option><option>POTENTIAL</option><option>INFORMATIONAL</option><option>REVIEW</option></select></div><div id='findings'>")
    for i, f in enumerate(ordered, 1):
        severity = str(f.get("severity", "INFO")).upper()
        fg, bg = HTML_COLORS.get(severity, HTML_COLORS["INFO"])
        status = _status(f)
        port = f"TCP/{f['port']}" if f.get("port") else "No port"
        title = str(f.get("title", "Finding"))
        evidence = str(f.get("evidence", "No evidence recorded"))
        recommendation = str(f.get("recommendation", "Review and remediate if confirmed."))
        haystack = " ".join((title, port, evidence, status, severity)).lower()
        parts.append(f"<article class='finding' data-sev='{h.escape(severity)}' data-state='{h.escape(status)}' data-search='{h.escape(haystack, quote=True)}' style='--sev:{fg};--bg:{bg}'><div class='meta'><span class='tag'>{h.escape(severity)}</span><span>{h.escape(status)}</span><span>{h.escape(port)}</span></div><h3>{i:02d}. {h.escape(title)}</h3><div class='field'><b>Evidence</b><pre>{h.escape(evidence)}</pre></div><div class='field'><b>Next step</b>{h.escape(_next_step(f))}</div><div class='field'><b>Remediation</b>{h.escape(recommendation)}</div><details><summary>Additional finding details</summary><p>Category: {h.escape(str(f.get('category','Not specified')))}</p><p>Confidence: {h.escape(str(f.get('confidence','Not specified')))}</p></details></article>")
    parts.append("</div><section class='panel'><h2>Assessment limitations</h2><ul>")
    for limitation in report["limitations"]:
        parts.append(f"<li>{h.escape(limitation)}</li>")
    parts.append("</ul><p class='muted'>Severity is preliminary triage, not a CVSS score. Validate findings within the authorized assessment scope.</p></section>")
    parts.append("""<script>const q=document.getElementById('q'),sev=document.getElementById('sev'),state=document.getElementById('state');function filter(){const term=q.value.toLowerCase();document.querySelectorAll('.finding').forEach(el=>{const okText=el.dataset.search.includes(term),okSev=sev.value==='ALL'||el.dataset.sev===sev.value,okState=state.value==='ALL'||el.dataset.state===state.value;el.hidden=!(okText&&okSev&&okState)})}q.addEventListener('input',filter);sev.addEventListener('change',filter);state.addEventListener('change',filter);</script></main></body></html>""")
    return "\n".join(parts)


def save_reports(target, services, findings, runs, version, include_html=False):
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    folder = Path("reports") / f"{target.replace(':', '_')}_{stamp}"
    folder.mkdir(parents=True, exist_ok=True)
    ordered = _ordered(findings)
    report = {
        "tool": "NetPen", "version": version, "target": target,
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "Full TCP discovery and selected service-aware checks",
        "services": services, "findings": ordered, "tool_runs": runs,
        "limitations": [
            "Version/banner matches are candidates and do not independently prove vulnerability.",
            "SearchSploit matches are research leads; verify affected versions and prerequisites.",
            "UDP scanning and credentialed host auditing are not included.",
            "NSE vuln category is opt-in and may be intrusive.",
            "A tool error or timeout may leave an assessment incomplete."
        ]
    }
    (folder / "findings.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    counts = _counts(ordered)
    statuses = _status_counts(ordered)
    lines = [
        f"NETPEN v{version}", "=" * 68,
        f"Target       : {target}", f"Scan time UTC: {report['scan_time_utc']}",
        f"Open TCP ports: {len([s for s in services if s.get('protocol') == 'tcp'])}",
        "", "ASSESSMENT ABSTRACT", "-" * 68,
        f"Findings: {len(ordered)} | Confirmed: {statuses['CONFIRMED']} | Potential: {statuses['POTENTIAL']} | Informational: {statuses['INFORMATIONAL']} | Review: {statuses['REVIEW']}",
        "", "SEVERITY SUMMARY", "-" * 68
    ]
    lines.extend([f"{k:<10}: {counts[k]}" for k in ORDER])
    lines += [f"{'TOTAL':<10}: {len(ordered)}", "", "FINDINGS", "=" * 68]
    if not ordered:
        lines.append("No findings generated. This does not prove the target is secure.")
    for i, f in enumerate(ordered, 1):
        port = f"TCP/{f['port']} " if f.get("port") else ""
        lines += [f"{i:02d}. [{f.get('severity', 'INFO')}] {port}{f.get('title', 'Finding')}",
                  f"    Status     : {_status(f)}", f"    Evidence   : {str(f.get('evidence', '')).strip()}",
                  f"    Next step  : {_next_step(f)}",
                  f"    Remediation: {f.get('recommendation', 'Review and remediate if confirmed.')}", ""]
    lines += ["SERVICE INVENTORY", "=" * 68]
    lines += [f"{s['port']}/{s['protocol']}  {s['service']}  {s['version']}" for s in services]
    lines += ["", "Note: Severity is preliminary triage, not a CVSS score."]
    (folder / "report.txt").write_text("\n".join(lines), encoding="utf-8")

    evidence_lines = [f"NETPEN RAW TOOL EVIDENCE - {target}", "=" * 72]
    for run in runs:
        evidence_lines += ["", f"Tool: {run.get('tool')}", f"Stage: {run.get('stage')}",
                           f"Status: {run.get('status', 'completed')}",
                           f"Return code: {run.get('returncode', 'N/A')}",
                           "Command: " + " ".join(map(str, run.get("command", [])))]
        if run.get("stdout"):
            evidence_lines += ["", "STDOUT:", run["stdout"]]
        if run.get("stderr"):
            evidence_lines += ["", "STDERR:", run["stderr"]]
    (folder / "scan_evidence.txt").write_text("\n".join(evidence_lines), encoding="utf-8")

    if include_html:
        (folder / "report.html").write_text(_html_report(version, target, report, ordered), encoding="utf-8")
    return folder
