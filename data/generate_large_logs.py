"""
generate_large_logs.py

Creates a large fake SSH login log (2000 lines by default) that looks like a
real /var/log/auth.log. It mixes lots of normal logins with several attackers,
so you can study how the detector behaves on bigger data.

Run it from the project root:
    python3 data/generate_large_logs.py          # 2000 lines
    python3 data/generate_large_logs.py 5000     # any number you like (min 500)

Output: data/large_auth.log
"""

import random                                   # random numbers: times, ports, names
import sys                                      # lets us read the optional line count
from datetime import datetime, timedelta        # date and time maths
from pathlib import Path                        # safe file paths

TOTAL_LINES = int(sys.argv[1]) if len(sys.argv) > 1 else 2000   # how many log lines to create
if TOTAL_LINES < 500:                                           # attackers alone need ~400 lines
    sys.exit("Please ask for at least 500 lines.")              # stop with a friendly message

random.seed(7)                                  # same seed = same file each run (repeatable)

START = datetime(2026, 1, 20, 0, 0, 0)          # log starts at midnight on 20 Jan 2026
HOURS = 48                                      # and covers 48 hours

events = []                                     # every log line is kept here as (time, text)
truth = []                                      # notes about what the detector SHOULD find


def make_line(ts, outcome, user, ip, invalid=False):
    """Build one log line in the same format as a real SSH server writes."""
    stamp = ts.strftime("%b %d %H:%M:%S")                         # e.g. "Jan 20 14:02:01"
    who = f"invalid user {user}" if invalid else user             # unknown accounts say "invalid user"
    pid = random.randint(1000, 9999)                              # fake process number
    port = random.randint(40000, 65000)                           # fake source port
    return (f"{stamp} server sshd[{pid}]: {outcome} password for "
            f"{who} from {ip} port {port} ssh2")                  # the finished log line


def random_start():
    """Pick a random moment in the 48 hours (leaving room at both ends)."""
    return START + timedelta(seconds=random.randint(3600, HOURS * 3600 - 7200))


def add_fails(start, ip, users, count, gap, invalid=False):
    """Add `count` failed logins from one IP; returns the time of the last one."""
    t = start                                                     # begin at the start time
    for i in range(count):                                        # one loop = one failed login
        t += timedelta(seconds=random.randint(*gap))              # wait a few seconds between tries
        user = users[i % len(users)]                              # cycle through the usernames given
        events.append((t, make_line(t, "Failed", user, ip, invalid)))   # save the line
    return t                                                      # time of the last failure


def add_success(after, ip, user):
    """Add one successful login a few seconds after `after`."""
    t = after + timedelta(seconds=random.randint(3, 8))           # success comes just after the last fail
    events.append((t, make_line(t, "Accepted", user, ip)))        # save the line


# ---------------------------------------------------------------- ATTACKERS
# All attacker IPs come from reserved "documentation" ranges, so they never belong to real people.

NAMES = ["admin", "root", "test", "user", "oracle", "postgres", "ubuntu", "deploy",
         "git", "svn", "ftp", "guest", "mysql", "jenkins", "pi", "nagios", "tomcat",
         "www", "backup", "support", "info", "dev", "demo", "hadoop", "elastic"]   # 25 common account names

# 1) Brute force, 30 tries on one account
add_fails(random_start(), "203.0.113.10", ["admin"], 30, (2, 5))
truth.append("203.0.113.10   Brute Force          (30 fails on 'admin')")

# 2) Brute force, 18 tries on one account
add_fails(random_start(), "203.0.113.11", ["root"], 18, (2, 6))
truth.append("203.0.113.11   Brute Force          (18 fails on 'root')")

# 3) Sustained brute force, 150 tries over about 40 minutes (a persistent attacker)
add_fails(random_start(), "203.0.113.12", ["root"], 150, (10, 20))
truth.append("203.0.113.12   Brute Force          (150 fails over ~40 minutes)")

# 4) Credential stuffing, 14 different usernames, one try each
add_fails(random_start(), "198.51.100.20", NAMES[:14], 14, (3, 8), invalid=True)
truth.append("198.51.100.20  Credential Stuffing  (14 different usernames)")

# 5) Credential stuffing, 25 different usernames, one try each
add_fails(random_start(), "198.51.100.21", NAMES, 25, (3, 8), invalid=True)
truth.append("198.51.100.21  Credential Stuffing  (25 different usernames)")

# 6) Brute force that SUCCEEDS: 16 fails then a successful login
last = add_fails(random_start(), "192.0.2.30", ["root"], 16, (2, 5))
add_success(last, "192.0.2.30", "root")
truth.append("192.0.2.30     Brute Force + Possible Compromise  (16 fails, then success as 'root')")

# 7) Another brute force that succeeds: 12 fails then a successful login
last = add_fails(random_start(), "192.0.2.31", ["admin"], 12, (2, 5))
add_success(last, "192.0.2.31", "admin")
truth.append("192.0.2.31     Brute Force + Possible Compromise  (12 fails, then success as 'admin')")

# ---------------------------------------------------------------- NEAR MISSES (must NOT alert)
# Real people sometimes mistype a password a few times. These must stay quiet.
last = add_fails(random_start(), "10.0.0.200", ["sara"], 3, (4, 9))     # 3 typos...
add_success(last, "10.0.0.200", "sara")                                 # ...then the right password
last = add_fails(random_start(), "10.0.0.201", ["mark"], 4, (4, 9))     # 4 typos...
add_success(last, "10.0.0.201", "mark")                                 # ...then the right password
truth.append("10.0.0.200/201 NO alert expected   (normal people mistyping 3-4 times)")

# ---------------------------------------------------------------- NORMAL TRAFFIC
PEOPLE = ["mark", "sara", "john", "priya", "amit", "neha", "raj", "anita", "kiran", "vikas",
          "pooja", "rahul", "sneha", "arjun", "divya", "manoj", "isha", "rohan", "tina", "varun",
          "meera", "sunil", "kavya", "nikhil", "reema", "ajay", "lata", "deepak", "jyoti", "harsh"]   # 30 staff
HOME_IP = {name: f"10.0.0.{i + 1}" for i, name in enumerate(PEOPLE)}   # each person always logs in from their own IP

while len(events) < TOTAL_LINES:                                       # keep going until we reach the target size
    ts = START + timedelta(seconds=random.randint(0, HOURS * 3600))    # a random moment in the 48 hours
    name = random.choice(PEOPLE)                                       # a random staff member
    ip = HOME_IP[name]                                                 # their usual IP address
    room_for_typo = TOTAL_LINES - len(events) >= 2                     # a typo needs two lines (fail + success)
    if room_for_typo and random.random() < 0.08:                       # about 8% of logins start with one typo
        events.append((ts, make_line(ts, "Failed", name, ip)))         # the mistyped password
        ts += timedelta(seconds=random.randint(3, 10))                 # they retry a few seconds later
    events.append((ts, make_line(ts, "Accepted", name, ip)))           # the successful login

# ---------------------------------------------------------------- SAVE THE FILE
events.sort(key=lambda e: e[0])                                        # put every line in time order, like a real log
out = Path(__file__).resolve().parent / "large_auth.log"               # save next to this script, in data/
out.write_text("\n".join(text for _, text in events) + "\n")           # write one log line per row

print(f"Wrote {len(events)} log lines to {out}\n")
print("What the detector SHOULD find (ground truth):")
for note in truth:                                                     # print the answer key
    print("  " + note)
