"""Detection rules: turn log lines into alerts."""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SSH = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) .*?sshd\[\d+\]: (Failed|Accepted) password "
                 r"for (?:invalid user )?(\S+) from (\S+)")
WEB = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "\S+ (\S+)[^"]*" (\d{3})')
RULES = [  # name, severity, MITRE ATT&CK id, pattern
    ("SQL injection attempt", "High", "T1190",
     r"union\s+(all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)"),
    ("Cross-site scripting attempt", "Medium", "T1190", r"<script|onerror\s*=|javascript:"),
    ("Path traversal attempt", "High", "T1190", r"\.\./|/etc/passwd"),
]


def alert(ip, rule, severity, mitre, evidence):
    return {"ip": ip, "rule": rule, "severity": severity, "mitre": mitre,
            "evidence": evidence[:200]}


def analyse(lines):
    found, failures, brute = {}, defaultdict(list), {}
    for line in lines:
        line = line.strip()[:2000]
        if m := SSH.match(line):
            stamp, status, user, ip = m.groups()
            try:
                when = datetime.strptime("2000 " + stamp, "%Y %b %d %H:%M:%S")
            except ValueError:
                continue
            if status == "Failed":
                recent = [t for t in failures[ip] if when - t <= timedelta(minutes=5)]
                failures[ip] = recent + [when]
                if len(failures[ip]) >= 5:
                    brute[ip] = alert(ip, "SSH brute force", "High", "T1110", line)
            elif ip in brute:
                brute[ip].update(rule="SSH brute force, then login", severity="Critical",
                                 evidence=line[:200])
        elif m := WEB.match(line):
            ip, path, _ = m.groups()
            decoded = unquote_plus(path)
            for name, severity, mitre, pattern in RULES:
                if re.search(pattern, decoded, re.I):
                    found.setdefault((ip, name), alert(ip, name, severity, mitre, line))
    return list(brute.values()) + list(found.values())
