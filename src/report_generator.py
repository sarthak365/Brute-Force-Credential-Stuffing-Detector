"""
report_generator.py

Turns enriched alerts into a polished, analyst-style Markdown triage
report - the actual deliverable a SOC analyst would hand to a team lead.
"""

from datetime import datetime


SEVERITY_MAP = {
    "Possible Compromise": "CRITICAL",
    "Credential Stuffing": "HIGH",
    "Brute Force": "MEDIUM",
}

MITRE_MAP = {
    "Possible Compromise": "T1110 - Brute Force (successful)",
    "Credential Stuffing": "T1110.004 - Credential Stuffing",
    "Brute Force": "T1110.001 - Password Guessing",
}

RECOMMENDATIONS = {
    "Brute Force": "Block source IP at firewall/edge. Monitor for continued attempts. "
                   "Consider enabling account lockout after N failed attempts.",
    "Credential Stuffing": "Block source IP. Force password resets for all targeted "
                            "accounts. Strongly recommend enabling MFA.",
    "Possible Compromise": "IMMEDIATE ACTION: Disable the compromised account. Force "
                            "password reset. Review session/command history for the "
                            "account. Block source IP. Escalate to incident response.",
}


def severity_rank(alert_type):
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return order.get(SEVERITY_MAP.get(alert_type, "LOW"), 3)


def format_alert(alert):
    severity = SEVERITY_MAP.get(alert["type"], "LOW")
    mitre = MITRE_MAP.get(alert["type"], "N/A")
    action = RECOMMENDATIONS.get(alert["type"], "Review manually.")
    enrich = alert.get("enrichment", {})

    lines = []
    lines.append(f"## [{severity}] {alert['type']} — `{alert['src_ip']}`")
    lines.append("")
    lines.append(f"- **MITRE ATT&CK:** {mitre}")

    if alert["type"] == "Brute Force":
        lines.append(f"- **Failed attempts:** {alert['fail_count']} "
                      f"within {alert['window_minutes']} minute(s)")
        lines.append(f"- **Usernames targeted:** {alert['usernames_targeted']}")
    elif alert["type"] == "Credential Stuffing":
        lines.append(f"- **Unique usernames tried:** {alert['unique_usernames_tried']}")
        lines.append(f"- **Total attempts:** {alert['total_attempts']}")
    elif alert["type"] == "Possible Compromise":
        lines.append(f"- **Account compromised:** {alert['username']}")
        lines.append(f"- **Failed attempts before success:** "
                      f"{alert['failed_attempts_before_success']}")
        lines.append(f"- **Successful login time:** {alert['success_time']}")

    lines.append(f"- **Location:** {enrich.get('city', 'N/A')}, "
                  f"{enrich.get('region', 'N/A')}, {enrich.get('country', 'N/A')}")
    lines.append(f"- **Organization/ISP:** {enrich.get('org', 'N/A')}")
    lines.append(f"- **Recommended action:** {action}")
    lines.append("")

    return "\n".join(lines)


def generate_report(enriched_alerts, log_source="data/sample_auth.log"):
    sorted_alerts = sorted(enriched_alerts, key=lambda a: severity_rank(a["type"]))

    report = []
    report.append("# SOC Triage Report")
    report.append("")
    report.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"**Log source:** `{log_source}`")
    report.append(f"**Total alerts:** {len(sorted_alerts)}")
    report.append("")

    report.append("## Summary")
    report.append("")
    report.append("| Severity | Type | Source IP | Location |")
    report.append("|---|---|---|---|")
    for a in sorted_alerts:
        severity = SEVERITY_MAP.get(a["type"], "LOW")
        enrich = a.get("enrichment", {})
        location = f"{enrich.get('city', 'N/A')}, {enrich.get('country', 'N/A')}"
        report.append(f"| {severity} | {a['type']} | `{a['src_ip']}` | {location} |")
    report.append("")

    report.append("## Detailed Findings")
    report.append("")
    for a in sorted_alerts:
        report.append(format_alert(a))

    return "\n".join(report)


if __name__ == "__main__":
    import sys
    sys.path.insert(0, ".")
    from src.parser import parse_log_file
    from src.detectors import run_all_detectors
    from src.enrichment import enrich_alerts

    df = parse_log_file("data/sample_auth.log")
    alerts = run_all_detectors(df)
    enriched = enrich_alerts(alerts)
    report_text = generate_report(enriched)

    output_path = "reports/sample_report.md"
    with open(output_path, "w") as f:
        f.write(report_text)

    print(f"Report written to {output_path}\n")
    print(report_text)
