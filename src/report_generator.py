"""
report_generator.py  -  turns the alerts into a readable SOC triage report.

The detectors (detectors.py) decide WHAT happened and HOW SERIOUS it is.
This file only formats that information into a Markdown report a person can read.

Run it like this:
    python3 src/report_generator.py                       (uses data/sample_auth.log)
    python3 src/report_generator.py data/large_auth.log   (uses the file you name)
The report is saved in the reports/ folder, named after the log file.
"""

import os  # os lets us create folders and work with file names
from datetime import datetime  # datetime gives us the current date and time

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]  # weakest -> strongest

URGENCY = {  # how fast a person should react, by severity
    "CRITICAL": "Respond immediately (within minutes)",
    "HIGH": "Investigate within 1 hour",
    "MEDIUM": "Review within the working day",
    "LOW": "Log and monitor",
}

MITRE_MAP = {  # the standard attack-technique label for each alert type (MITRE ATT&CK)
    "Brute Force": "T1110.001 - Password Guessing",
    "Credential Stuffing": "T1110.004 - Credential Stuffing",
    "Possible Compromise": "T1078 - Valid Accounts (attacker logged in successfully)",
}

RECOMMENDATIONS = {  # what the security team should do, by alert type
    "Brute Force": "Block the source IP at the firewall. Enable account lockout after repeated "
                   "failures. Monitor the targeted account.",
    "Credential Stuffing": "Block the source IP. Force password resets for the targeted accounts. "
                           "Strongly recommend enabling MFA.",
    "Possible Compromise": "IMMEDIATE ACTION: disable the compromised account, force a password "
                           "reset, review what the account did after logging in, block the source "
                           "IP, and escalate to incident response.",
}


def severity_rank(level):
    """Turn a severity word into a number so reports can be sorted (CRITICAL first)."""
    return SEVERITY_ORDER.index(level) if level in SEVERITY_ORDER else 0  # unknown word -> lowest


def location_text(enrich):
    """Turn the IP lookup result into one readable line."""
    if "error" in enrich:  # the lookup failed (no internet, bad token...)
        return "Lookup unavailable"  # say so instead of crashing
    return (f"{enrich.get('city', 'N/A')}, {enrich.get('region', 'N/A')}, "
            f"{enrich.get('country', 'N/A')}")  # city, region, country


def format_alert(alert):
    """Build the detailed section for ONE alert."""
    severity = alert.get("severity", "LOW")  # severity the detector decided
    enrich = alert.get("enrichment", {})  # location/ISP info (may be empty)

    lines = []  # the report text is built line by line in this list
    lines.append(f"## [{severity}] {alert['type']} — `{alert['src_ip']}`")  # heading
    lines.append("")  # blank line
    lines.append(f"- **Response time:** {URGENCY.get(severity, '')}")  # how fast to react
    lines.append(f"- **Why this severity:** {alert.get('severity_reason', 'N/A')}")  # reason
    lines.append(f"- **MITRE ATT&CK:** {MITRE_MAP.get(alert['type'], 'N/A')}")  # technique label

    if alert["type"] == "Brute Force":  # details specific to brute force
        lines.append(f"- **Pattern:** {alert.get('pattern', 'N/A')}")  # fast burst or slow
        lines.append(f"- **Failed attempts:** {alert['fail_count']} within "
                     f"{alert['window_minutes']} minute(s)")  # failures in the trigger window
        lines.append(f"- **Total failed attempts:** {alert.get('total_failures', 'N/A')}")  # overall
        lines.append(f"- **Attack duration:** {alert.get('duration_minutes', 'N/A')} minutes")  # length
        lines.append(f"- **Usernames targeted:** {alert['usernames_targeted']}")  # accounts attacked
    elif alert["type"] == "Credential Stuffing":  # details specific to credential stuffing
        lines.append(f"- **Different usernames tried:** {alert['unique_usernames_tried']}")  # list size
        lines.append(f"- **Total attempts:** {alert['total_attempts']}")  # all attempts
    elif alert["type"] == "Possible Compromise":  # details specific to compromise
        lines.append(f"- **Account compromised:** {alert['username']}")  # which account
        lines.append(f"- **Failed attempts before success:** "
                     f"{alert['failed_attempts_before_success']}")  # failures first
        lines.append(f"- **Successful login time:** {alert['success_time']}")  # when

    lines.append(f"- **Location:** {location_text(enrich)}")  # where the IP is from
    lines.append(f"- **Organization/ISP:** {enrich.get('org', 'N/A')}")  # who owns the IP
    lines.append(f"- **Recommended action:** {RECOMMENDATIONS.get(alert['type'], 'Review manually.')}")  # fix
    lines.append("")  # blank line after the section
    return "\n".join(lines)  # join all lines into one block of text


def generate_report(enriched_alerts, log_source="data/sample_auth.log"):
    """Build the full report: header, counts, summary table, then every alert."""
    alerts = sorted(enriched_alerts, key=lambda a: -severity_rank(a.get("severity", "LOW")))  # worst first

    counts = {level: 0 for level in SEVERITY_ORDER}  # start every severity count at zero
    for a in alerts:  # go through every alert
        counts[a.get("severity", "LOW")] += 1  # add one to its severity

    report = []  # the report text is built line by line in this list
    report.append("# SOC Triage Report")  # title
    report.append("")  # blank line
    report.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")  # date and time
    report.append(f"**Log source:** `{log_source}`")  # which log we analysed
    report.append(f"**Total alerts:** {len(alerts)}  "
                  f"(CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | "
                  f"MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']})")  # totals by severity
    report.append("")  # blank line

    report.append("## Summary")  # summary section
    report.append("")  # blank line
    report.append("| Severity | Type | Source IP | Location |")  # table header
    report.append("|---|---|---|---|")  # table header divider
    for a in alerts:  # one table row per alert
        location = location_text(a.get("enrichment", {}))  # readable location
        report.append(f"| {a.get('severity', 'LOW')} | {a['type']} | `{a['src_ip']}` | {location} |")  # row
    report.append("")  # blank line

    report.append("## Detailed Findings")  # details section
    report.append("")  # blank line
    for a in alerts:  # one detailed block per alert
        report.append(format_alert(a))  # add it
    return "\n".join(report)  # join everything into one text


if __name__ == "__main__":  # this part only runs when you type: python3 src/report_generator.py
    import sys  # sys lets us read what you typed after the file name
    sys.path.insert(0, ".")  # so "from src.parser" works from the project folder
    from src.parser import parse_log_file  # reads the log file into a table
    from src.detectors import run_all_detectors  # finds the attacks
    from src.enrichment import enrich_alerts  # adds location/ISP to each alert

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_auth.log"  # input log file
    stem = os.path.splitext(os.path.basename(log_path))[0]  # file name without ".log"
    out_path = sys.argv[2] if len(sys.argv) > 2 else f"reports/{stem}_report.md"  # where to save

    df = parse_log_file(log_path)  # step 1: read the log
    alerts = run_all_detectors(df)  # step 2: detect attacks and set severity
    enriched = enrich_alerts(alerts)  # step 3: look up where each IP comes from
    report_text = generate_report(enriched, log_source=log_path)  # step 4: write the report

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)  # make sure the folder exists
    with open(out_path, "w") as f:  # open the output file for writing
        f.write(report_text)  # save the report

    print(f"Report written to {out_path}\n")  # tell the user where it is
    print(report_text)  # also show it on screen
