"""
detectors.py  -  the "brain" of the project.

It looks at the parsed login table and finds three kinds of attack, then gives
every finding a SEVERITY (LOW / MEDIUM / HIGH / CRITICAL) with a written reason.

HOW EACH ATTACK IS DECIDED
------------------------------------------------------------------------------
1) BRUTE FORCE  = one IP keeps guessing passwords for only 1-2 accounts.
   It is flagged if EITHER of these is true:
     FAST burst : 10 or more failed logins inside any 5 minutes
     SLOW burst : 30 or more failed logins inside any 60 minutes
   Severity depends on how hard and how LONG the attacker keeps going:
     MEDIUM   : 10-19 failures in a short burst, under 30 failures in total
     HIGH     : 20+ failures inside 5 minutes, OR 30+ failures in total
     CRITICAL : 50+ failures inside 5 minutes, OR 100+ failures in total
   (So a person who keeps trying and trying can no longer stay at MEDIUM.)

2) CREDENTIAL STUFFING = one IP tries MANY different usernames (a stolen list).
   It is flagged if 8 or more different usernames fail inside any 10 minutes.
     HIGH     : 8-19 different usernames (the attacker owns a leaked list)
     CRITICAL : 20+ different usernames (mass, automated attack)

3) POSSIBLE COMPROMISE = a login SUCCEEDED right after a burst of failures
   from the same IP (5+ failures in the 5 minutes before the success).
     CRITICAL : always, because the attacker may already be inside.

ESCALATION RULE
   If an IP has a Possible Compromise, ALL alerts from that IP become CRITICAL,
   because the guessing or stuffing worked.
------------------------------------------------------------------------------
"""

import pandas as pd  # pandas = library for tables; our parsed log is a table (DataFrame)

# ============================== SETTINGS ==============================
# Change a number here and the whole tool changes behaviour. No other edits needed.

BRUTE_FAST_WINDOW_MIN = 5       # "fast" brute force looks at any 5-minute slice of time
BRUTE_FAST_MIN_FAILS = 10       # ...and flags it when that slice holds 10+ failed logins
BRUTE_SLOW_WINDOW_MIN = 60      # "slow" brute force looks at any 60-minute slice of time
BRUTE_SLOW_MIN_FAILS = 30       # ...and flags it when that slice holds 30+ failed logins
BRUTE_MAX_USERNAMES = 2         # brute force targets only 1-2 accounts (more = stuffing)

BRUTE_HIGH_BURST = 20           # 20+ failures within 5 minutes -> at least HIGH
BRUTE_HIGH_TOTAL = 30           # 30+ failures overall (persistent attacker) -> at least HIGH
BRUTE_CRITICAL_BURST = 50       # 50+ failures within 5 minutes -> CRITICAL
BRUTE_CRITICAL_TOTAL = 100      # 100+ failures overall (never gives up) -> CRITICAL

STUFF_WINDOW_MIN = 10           # credential stuffing looks at any 10-minute slice of time
STUFF_MIN_USERNAMES = 8         # flag it when 8+ DIFFERENT usernames fail in that slice
STUFF_CRITICAL_USERNAMES = 20   # 20+ different usernames -> CRITICAL (mass attack)

COMPROMISE_LOOKBACK_MIN = 5     # for a successful login, look back 5 minutes
COMPROMISE_MIN_FAILS = 5        # ...and flag it if the same IP failed 5+ times in that time

PRIVILEGED_ACCOUNTS = {"root", "admin", "administrator"}  # powerful accounts (extra important)

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]    # weakest -> strongest


def severity_rank(level):
    """Turn a severity word into a number so we can compare them (LOW=0 ... CRITICAL=3)."""
    return SEVERITY_ORDER.index(level)  # position of the word in the list above


# ============================ 1) BRUTE FORCE ============================
def brute_force_severity(burst_fails, total_fails):
    """Decide the severity of a brute-force attack from how hard (burst) and how long (total)."""
    if burst_fails >= BRUTE_CRITICAL_BURST or total_fails >= BRUTE_CRITICAL_TOTAL:  # extreme volume
        return "CRITICAL", (f"{total_fails} failed logins in total ({burst_fails} in the busiest "
                            f"{BRUTE_FAST_WINDOW_MIN} minutes). Rule: {BRUTE_CRITICAL_BURST}+ in "
                            f"{BRUTE_FAST_WINDOW_MIN} min or {BRUTE_CRITICAL_TOTAL}+ in total = "
                            f"sustained automated attack.")  # explain WHY it is critical
    if burst_fails >= BRUTE_HIGH_BURST or total_fails >= BRUTE_HIGH_TOTAL:  # heavy or persistent
        return "HIGH", (f"{total_fails} failed logins in total ({burst_fails} in the busiest "
                        f"{BRUTE_FAST_WINDOW_MIN} minutes). Rule: {BRUTE_HIGH_BURST}+ in "
                        f"{BRUTE_FAST_WINDOW_MIN} min or {BRUTE_HIGH_TOTAL}+ in total = "
                        f"persistent attacker.")  # explain WHY it is high
    return "MEDIUM", (f"{total_fails} failed logins in total ({burst_fails} in the busiest "
                      f"{BRUTE_FAST_WINDOW_MIN} minutes). Rule: a short burst of "
                      f"{BRUTE_FAST_MIN_FAILS}-{BRUTE_HIGH_BURST - 1} failures = early-stage "
                      f"guessing.")  # small attack -> medium


def detect_brute_force(df):
    """Find IPs that keep guessing passwords for just 1-2 accounts."""
    alerts = []  # we collect every finding in this list
    failed = df[df["outcome"] == "Failed"]  # keep only the failed-login rows

    for ip, group in failed.groupby("src_ip"):  # look at each IP address separately
        if group["username"].nunique() > BRUTE_MAX_USERNAMES:  # many accounts tried?
            continue  # that is credential stuffing, not brute force -> skip this IP

        group = group.sort_values("timestamp")  # put this IP's failures in time order
        ones = pd.Series(1, index=pd.DatetimeIndex(group["timestamp"]))  # a "1" at each failure time
        fast_max = int(ones.rolling(f"{BRUTE_FAST_WINDOW_MIN}min").sum().max())  # most failures in any 5 min
        slow_max = int(ones.rolling(f"{BRUTE_SLOW_WINDOW_MIN}min").sum().max())  # most failures in any 60 min
        total = len(group)  # all failures from this IP in the whole log

        fast_hit = fast_max >= BRUTE_FAST_MIN_FAILS  # did it hit the fast-burst rule?
        slow_hit = slow_max >= BRUTE_SLOW_MIN_FAILS  # did it hit the slow-and-steady rule?
        if not (fast_hit or slow_hit):  # neither rule matched
            continue  # this IP is not a brute-force attacker

        severity, reason = brute_force_severity(fast_max, total)  # work out how serious it is
        minutes = (group["timestamp"].max() - group["timestamp"].min()).total_seconds() / 60  # attack length

        alerts.append({  # write down the finding
            "type": "Brute Force",  # name of the attack
            "src_ip": ip,  # who attacked
            "fail_count": fast_max if fast_hit else slow_max,  # failures in the window that triggered it
            "window_minutes": BRUTE_FAST_WINDOW_MIN if fast_hit else BRUTE_SLOW_WINDOW_MIN,  # which window
            "usernames_targeted": int(group["username"].nunique()),  # how many accounts were attacked
            "total_failures": total,  # failures over the whole log
            "duration_minutes": round(minutes, 1),  # how long the attacker kept going
            "pattern": "fast burst" if fast_hit else "slow and persistent",  # style of attack
            "severity": severity,  # LOW / MEDIUM / HIGH / CRITICAL
            "severity_reason": reason,  # plain-English explanation
        })
    return alerts  # hand the findings back


# ========================= 2) CREDENTIAL STUFFING =========================
def detect_credential_stuffing(df):
    """Find IPs that try MANY different usernames in a short time (a stolen-password list)."""
    alerts = []  # findings go here
    failed = df[df["outcome"] == "Failed"]  # only failed logins matter
    window = pd.Timedelta(minutes=STUFF_WINDOW_MIN)  # the 10-minute slice as a time length

    for ip, group in failed.groupby("src_ip"):  # check each IP on its own
        group = group.sort_values("timestamp")  # time order
        times = list(group["timestamp"])  # list of failure times
        users = list(group["username"])  # list of usernames, same order
        in_window = {}  # username -> attempts currently inside the sliding window
        start = 0  # left edge of the sliding window (index in the lists)
        best = 0  # most different usernames ever seen inside one window

        for end in range(len(times)):  # move the right edge one failure at a time
            in_window[users[end]] = in_window.get(users[end], 0) + 1  # add the new attempt
            while times[end] - times[start] > window:  # left edge too old (over 10 min)?
                in_window[users[start]] -= 1  # remove the oldest attempt
                if in_window[users[start]] == 0:  # that username is no longer in the window
                    del in_window[users[start]]  # forget it
                start += 1  # slide the left edge forward
            best = max(best, len(in_window))  # remember the biggest number of different usernames

        if best < STUFF_MIN_USERNAMES:  # not enough different usernames
            continue  # not credential stuffing

        if best >= STUFF_CRITICAL_USERNAMES:  # a huge list was tried
            severity = "CRITICAL"  # mass automated attack
            reason = (f"{best} different usernames tried within {STUFF_WINDOW_MIN} minutes. "
                      f"Rule: {STUFF_CRITICAL_USERNAMES}+ usernames = mass automated attack.")
        else:  # a smaller (but still dangerous) list
            severity = "HIGH"  # stuffing means the attacker holds leaked credentials
            reason = (f"{best} different usernames tried within {STUFF_WINDOW_MIN} minutes. "
                      f"Rule: {STUFF_MIN_USERNAMES}-{STUFF_CRITICAL_USERNAMES - 1} usernames = "
                      f"attacker is using a leaked list.")

        alerts.append({  # write down the finding
            "type": "Credential Stuffing",  # name of the attack
            "src_ip": ip,  # who attacked
            "unique_usernames_tried": best,  # different usernames inside the busiest window
            "total_attempts": len(group),  # all failed attempts from this IP
            "window_minutes": STUFF_WINDOW_MIN,  # the window size used
            "severity": severity,  # how serious
            "severity_reason": reason,  # why
        })
    return alerts  # hand the findings back


# =========================== 3) POSSIBLE COMPROMISE ===========================
def detect_compromise(df):
    """Find successful logins that came right after a burst of failures from the same IP."""
    alerts = []  # findings go here
    lookback = pd.Timedelta(minutes=COMPROMISE_LOOKBACK_MIN)  # how far back we look (5 minutes)

    for ip, group in df.groupby("src_ip"):  # check each IP on its own
        group = group.sort_values("timestamp")  # time order
        failed = group[group["outcome"] == "Failed"]  # this IP's failures
        already = set()  # accounts we already raised an alert for (avoid duplicates)

        for row in group[group["outcome"] == "Accepted"].itertuples():  # each successful login
            if row.username in already:  # already reported this account for this IP
                continue  # skip duplicates
            recent = failed[(failed["timestamp"] >= row.timestamp - lookback) &
                            (failed["timestamp"] <= row.timestamp)]  # failures just before the success
            if len(recent) < COMPROMISE_MIN_FAILS:  # fewer than 5 failures first
                continue  # looks like a normal user who mistyped, not an attack

            already.add(row.username)  # remember we alerted on this account
            extra = " Account is privileged." if row.username in PRIVILEGED_ACCOUNTS else ""  # root/admin note
            alerts.append({  # write down the finding
                "type": "Possible Compromise",  # name of the attack
                "src_ip": ip,  # who got in
                "username": row.username,  # which account they got into
                "failed_attempts_before_success": len(recent),  # failures right before the success
                "success_time": str(row.timestamp),  # when they got in
                "severity": "CRITICAL",  # always the highest level
                "severity_reason": (f"Login succeeded right after {len(recent)} failures from the same "
                                    f"IP within {COMPROMISE_LOOKBACK_MIN} minutes. Rule: success after "
                                    f"{COMPROMISE_MIN_FAILS}+ failures = attacker may be inside.{extra}"),
            })
    return alerts  # hand the findings back


# ================================ RUN ALL ================================
def run_all_detectors(df):
    """Run the three detectors, apply the escalation rule, and sort most serious first."""
    if df.empty:  # nothing was parsed from the log
        return []  # so there is nothing to detect

    alerts = detect_brute_force(df) + detect_credential_stuffing(df) + detect_compromise(df)  # all findings

    compromised_ips = {a["src_ip"] for a in alerts if a["type"] == "Possible Compromise"}  # IPs that got in
    for a in alerts:  # check every finding
        if a["src_ip"] in compromised_ips and a["type"] != "Possible Compromise":  # same IP also got in
            if severity_rank(a["severity"]) < severity_rank("CRITICAL"):  # not already critical
                a["severity"] = "CRITICAL"  # the attack worked, so raise it
                a["severity_reason"] += " ESCALATED to CRITICAL: this IP later logged in successfully."  # say why

    alerts.sort(key=lambda a: (-severity_rank(a["severity"]), a["src_ip"]))  # most serious first
    return alerts  # final list


# ============================ RUN FROM TERMINAL ============================
if __name__ == "__main__":  # this part only runs when you type: python3 src/detectors.py
    import sys  # sys lets us read what you typed after the file name
    sys.path.insert(0, ".")  # so "from src.parser" works from the project folder
    from src.parser import parse_log_file  # our log reader

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_auth.log"  # log file to analyse
    df = parse_log_file(log_path)  # read the log into a table
    alerts = run_all_detectors(df)  # find the attacks

    print(f"Log file : {log_path}")  # which file we analysed
    print(f"Log lines: {len(df)} login events parsed")  # how many events we read
    print(f"Alerts   : {len(alerts)}\n")  # how many attacks we found
    for a in alerts:  # show each alert
        print(f"[{a['severity']:<8}] {a['type']:<20} {a['src_ip']}")  # one-line summary
        print(f"           why: {a['severity_reason']}\n")  # the reason in plain English
