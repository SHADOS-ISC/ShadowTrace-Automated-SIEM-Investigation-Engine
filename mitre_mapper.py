"""
mitre_mapper.py - evidence-based MITRE ATT&CK mapping for ShadowTrace.

Replaces the keyword-only map_mitre()/map_killchain() in analyzer.py.

Every technique returned carries:
  - confidence (High / Medium / Low) and a numeric score (0-1)
  - the list of evidence that justified it (what matched, where, how strong)

Three kinds of evidence are combined:
  1. TEXT   : whole-word patterns on offence description, categories, rule names,
              event names (scope "meta") and on payload/command lines ("payload").
  2. IOC    : indicators already extracted by analyzer.extract_iocs().
  3. BEHAVIOR: patterns computed from the event/flow rows themselves
              (many failed logins, scans, large outbound transfers, C2 ports).

Independent evidence raises confidence: score = 1 - prod(1 - weight_i).
A single weak keyword can never reach "High" on its own.
"""
import ipaddress
import re
from collections import defaultdict

# --------------------------------------------------------------------------
# Technique catalogue: id -> (name, ATT&CK tactic)
# --------------------------------------------------------------------------
TECHNIQUES = {
    "T1046":     ("Network Service Discovery", "Discovery"),
    "T1110":     ("Brute Force", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1078":     ("Valid Accounts", "Initial Access"),
    "T1190":     ("Exploit Public-Facing Application", "Initial Access"),
    "T1566":     ("Phishing", "Initial Access"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.007": ("JavaScript", "Execution"),
    "T1027":     ("Obfuscated Files or Information", "Defense Evasion"),
    "T1105":     ("Ingress Tool Transfer", "Command and Control"),
    "T1071":     ("Application Layer Protocol", "Command and Control"),
    "T1571":     ("Non-Standard Port", "Command and Control"),
    "T1003":     ("OS Credential Dumping", "Credential Access"),
    "T1558.003": ("Kerberoasting", "Credential Access"),
    "T1550.002": ("Pass the Hash", "Defense Evasion"),
    "T1552":     ("Unsecured Credentials", "Credential Access"),
    "T1528":     ("Steal Application Access Token", "Credential Access"),
    "T1021":     ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1021.002": ("SMB/Windows Admin Shares", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1136":     ("Create Account", "Persistence"),
    "T1098":     ("Account Manipulation", "Persistence"),
    "T1068":     ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1048":     ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1486":     ("Data Encrypted for Impact", "Impact"),
    "T1490":     ("Inhibit System Recovery", "Impact"),
    "T1498":     ("Network Denial of Service", "Impact"),
}

# --------------------------------------------------------------------------
# 1. TEXT rules: (technique, regex, scope, weight)
#    scope: "meta" = description/categories/rule+event names, "payload", "any"
#    Whole-word patterns only. Vague words (ssh, rdp, exploit) get low weights.
# --------------------------------------------------------------------------
_RAW_TEXT_RULES = [
    ("T1110",     r"\bbrute[- ]?force\b|\bmultiple (?:login|logon|authentication) fail", "meta", 0.50),
    ("T1110.003", r"\bpassword[- ]spray(?:ing)?\b", "meta", 0.60),
    ("T1190",     r"\bsql ?injection\b|\bsqli\b|\bremote code execution\b|\brce\b|\bweb (?:application )?(?:attack|exploit)", "meta", 0.50),
    ("T1190",     r"\bexploit(?:ation|ed)?\b", "meta", 0.20),
    ("T1046",     r"\b(?:port|network|host|vulnerability) ?scan(?:ning|ner)?\b|\bnmap\b|\bportscan\b", "meta", 0.50),
    ("T1021",     r"\blateral movement\b", "meta", 0.40),
    ("T1021.002", r"\\\\[^\\\s]+\\(?:admin|ipc|c)\$", "payload", 0.60),
    ("T1021.001", r"\bremote desktop\b|\brdp\b", "meta", 0.20),
    ("T1021.004", r"\bssh\b", "meta", 0.15),
    ("T1048",     r"\bexfiltrat\w*", "meta", 0.45),
    ("T1566",     r"\bphishing\b|\bspear[- ]?phish\w*", "meta", 0.50),
    ("T1059.001", r"\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b", "payload", 0.35),
    ("T1071",     r"\bbeacon(?:ing)?\b|\bc2\b|\bcommand and control\b", "any", 0.45),
    ("T1003",     r"\bmimikatz\b|sekurlsa|\bprocdump\b.{0,60}\blsass\b|\bcomsvcs\.dll\b.{0,40}minidump", "any", 0.75),
    ("T1558.003", r"\bkerberoast\w*", "any", 0.60),
    ("T1550.002", r"\bpass[- ]the[- ]hash\b", "any", 0.60),
    ("T1547.001", r"\\currentversion\\run(?:once)?\b", "payload", 0.70),
    ("T1053.005", r"\bschtasks(?:\.exe)?\s+/create\b", "payload", 0.70),
    ("T1053.005", r"\bscheduled task\b", "meta", 0.30),
    ("T1136",     r"\bnet\s+user\s+\S+\s+\S+\s+/add\b", "payload", 0.70),
    ("T1098",     r"\b(?:added to|member of) (?:the )?(?:admin\w*|privileged|domain admins) group\b", "meta", 0.40),
    ("T1105",     r"\bcertutil(?:\.exe)?\b.{0,40}-urlcache|\bbitsadmin\b.{0,40}/transfer|\bdownloadstring\b|\bdownloadfile\b", "payload", 0.65),
    ("T1486",     r"\bransomware\b", "any", 0.50),
    ("T1490",     r"\bvssadmin(?:\.exe)?\b.{0,20}delete\s+shadows|\bwbadmin\b.{0,20}delete\s+catalog", "payload", 0.80),
    ("T1498",     r"\bddos\b|\bdenial[- ]of[- ]service\b|\bsyn flood\b", "meta", 0.40),
    ("T1068",     r"\bprivilege escalation\b", "meta", 0.35),
]
TEXT_RULES = [(t, re.compile(p, re.I), s, w) for t, p, s, w in _RAW_TEXT_RULES]

# --------------------------------------------------------------------------
# 2. IOC rules: IOC name (from analyzer.IOC_PATTERNS) -> [(technique, weight)]
# --------------------------------------------------------------------------
IOC_RULES = {
    "PowerShell encoded":  [("T1059.001", 0.80)],
    "Remote download":     [("T1105", 0.60)],
    "SQL Injection":       [("T1190", 0.70)],
    "Directory traversal": [("T1190", 0.50)],
    "XSS":                 [("T1059.007", 0.30)],
    "CVE":                 [("T1190", 0.30)],        # a CVE mention is not proof of exploitation
    "Exposed credential":  [("T1552", 0.35)],
    "JWT":                 [("T1528", 0.25)],
}

# --------------------------------------------------------------------------
# 3. BEHAVIOR thresholds (tune to your environment)
# --------------------------------------------------------------------------
DANGEROUS_PORTS = {4444, 1337, 31337, 6666, 9001, 4445, 5555}
FAILED_LOGIN_MIN = 10        # failed logins from one source to one destination
FAILED_LOGIN_HIGH = 50
SPRAY_MIN_USERS = 10         # distinct usernames from one source, few tries each
SCAN_MIN = 15                # distinct ports (or hosts) hit by one source
SCAN_HIGH = 100
EXFIL_MIN_BYTES = 100 * 1024 ** 2
EXFIL_HIGH_BYTES = 1024 ** 3

_AUTH_RE = re.compile(r"login|logon|log on|authenticat|password|credential|\bssh\b|\brdp\b|\bkerberos\b", re.I)
_FAIL_RE = re.compile(r"fail|invalid|incorrect|denied|bad password|wrong password|reject", re.I)
_OK_RE = re.compile(r"success|succeeded|accepted|granted", re.I)

CONF_HIGH, CONF_MED, MIN_REPORTED = 0.70, 0.45, 0.20
MAX_EVIDENCE = 6


# ══ helpers ═════════════════════════════════════════════════════════════════

def _is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _port(v):
    try:
        p = int(v)
        return p if p > 0 else None
    except (TypeError, ValueError):
        return None


def _add(store, tid, source, detail, weight):
    ev = store[tid]
    if len(ev) < MAX_EVIDENCE:
        ev.append({"source": source, "detail": detail, "weight": round(weight, 2)})


def _confidence(evidence):
    p = 1.0
    for e in evidence:
        p *= 1.0 - e["weight"]
    score = min(1.0 - p, 0.95)
    label = "High" if score >= CONF_HIGH else "Medium" if score >= CONF_MED else "Low"
    return round(score, 2), label


# ══ evidence collectors ═════════════════════════════════════════════════════

def _text_evidence(store, off, events, rules, payload):
    meta = {
        "offence description": off.get("description") or "",
        "category": " | ".join(map(str, off.get("categories") or [])),
        "rule name": " | ".join(str(r.get("name")) for r in rules if r.get("name")),
        "event name": " | ".join(sorted({str(e.get("event_name")) for e in events if e.get("event_name")})[:100]),
    }
    sources = {k: ("meta", v) for k, v in meta.items()}
    sources["payload"] = ("payload", payload or "")
    for tid, rx, scope, weight in TEXT_RULES:
        for src, (src_scope, text) in sources.items():
            if scope != "any" and scope != src_scope:
                continue
            m = rx.search(text)
            if m:
                _add(store, tid, src, "matched '{}'".format(m.group(0)[:80]), weight)
                break  # one evidence per rule: avoid double counting the same keyword


def _ioc_evidence(store, iocs, b64):
    for name, rules in IOC_RULES.items():
        if name in iocs:
            for tid, w in rules:
                _add(store, tid, "ioc", "{} found, e.g. {}".format(name, str(iocs[name][0])[:60]), w)
    if b64:
        susp = [b for b in b64 if b.get("suspicious")]
        if susp:
            _add(store, "T1027", "ioc", "{} suspicious Base64 payload(s) decoded".format(len(susp)), 0.50)
        else:
            _add(store, "T1027", "ioc", "{} Base64 blob(s) decoded, nothing suspicious inside".format(len(b64)), 0.20)


def _behavior_evidence(store, events, flows):
    rows = [(r, r.get("sourceip"), r.get("destinationip")) for r in list(events) + list(flows)]
    rows = [(r, s, d) for r, s, d in rows if s and d]

    # --- scans (vertical = many ports on one host, horizontal = one port on many hosts)
    vert, horiz = defaultdict(set), defaultdict(set)
    for r, s, d in rows:
        p = _port(r.get("destinationport"))
        if p:
            vert[(s, d)].add(p)
            horiz[(s, p)].add(d)
    if vert:
        (s, d), ports = max(vert.items(), key=lambda kv: len(kv[1]))
        if len(ports) >= SCAN_MIN:
            w = 0.80 if len(ports) >= SCAN_HIGH else 0.60
            _add(store, "T1046", "behavior", "{} distinct ports probed on {} by {}".format(len(ports), d, s), w)
    if horiz:
        (s, p), hosts = max(horiz.items(), key=lambda kv: len(kv[1]))
        if len(hosts) >= SCAN_MIN:
            w = 0.80 if len(hosts) >= SCAN_HIGH else 0.60
            _add(store, "T1046", "behavior", "{} hosts contacted on port {} by {}".format(len(hosts), p, s), w)

    # --- authentication failures
    fails = defaultdict(int)
    users_by_src = defaultdict(lambda: defaultdict(int))
    ok_by_src = defaultdict(int)
    for ev in events:
        label = "{} {}".format(ev.get("event_name") or "", ev.get("cat_name") or "")
        if not _AUTH_RE.search(label):
            continue
        s, d = ev.get("sourceip"), ev.get("destinationip")
        if _FAIL_RE.search(label):
            fails[(s, d)] += 1
            if ev.get("username"):
                users_by_src[s][str(ev["username"])] += 1
        elif _OK_RE.search(label):
            ok_by_src[s] += 1
    if fails:
        (s, d), n = max(fails.items(), key=lambda kv: kv[1])
        if n >= FAILED_LOGIN_MIN:
            w = 0.80 if n >= FAILED_LOGIN_HIGH else 0.60
            _add(store, "T1110", "behavior", "{} failed authentications {} -> {}".format(n, s, d), w)
    for s, users in users_by_src.items():
        if len(users) >= SPRAY_MIN_USERS and max(users.values()) <= 3:
            _add(store, "T1110.003", "behavior",
                 "{} different accounts tried (<=3 attempts each) from {}".format(len(users), s), 0.60)
    for (s, d), n in fails.items():
        if n >= FAILED_LOGIN_MIN and ok_by_src.get(s):
            _add(store, "T1078", "behavior",
                 "{} successful login(s) from {} after {} failures: possible compromised account".format(ok_by_src[s], s, n), 0.55)
            break

    # --- non-standard / known-bad ports
    bad = defaultdict(int)
    for r, s, d in rows:
        p = _port(r.get("destinationport"))
        if p in DANGEROUS_PORTS:
            bad[p] += 1
    if bad:
        p, n = max(bad.items(), key=lambda kv: kv[1])
        _add(store, "T1571", "behavior", "{} connection(s) to port {}".format(n, p), 0.50 if n >= 5 else 0.35)

    # --- large outbound transfers (internal -> external)
    out = defaultdict(int)
    for f in flows:
        s, d = f.get("sourceip"), f.get("destinationip")
        if s and d and _is_private(s) and not _is_private(d):
            out[(s, d)] += int(f.get("sourcebytes") or 0)
    if out:
        (s, d), total = max(out.items(), key=lambda kv: kv[1])
        if total >= EXFIL_MIN_BYTES:
            w = 0.70 if total >= EXFIL_HIGH_BYTES else 0.50
            _add(store, "T1048", "behavior", "{:.0f} MB sent {} -> {} (external)".format(total / 1024 ** 2, s, d), w)


# ══ public API ══════════════════════════════════════════════════════════════

def map_mitre(off, events, flows, rules, iocs, b64, payload):
    """Return ATT&CK techniques with confidence and evidence, best first.

    Items keep the keys the old version had (id, name, url) so the UI keeps working.
    """
    store = defaultdict(list)
    _text_evidence(store, off, events, rules, payload)
    _ioc_evidence(store, iocs, b64)
    _behavior_evidence(store, events, flows)

    out = []
    for tid, evidence in store.items():
        score, label = _confidence(evidence)
        if score < MIN_REPORTED:
            continue
        name, tactic = TECHNIQUES.get(tid, ("?", "?"))
        out.append({
            "id": tid, "name": name, "tactic": tactic,
            "confidence": label, "score": score, "evidence": evidence,
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/",
        })
    return sorted(out, key=lambda t: (-t["score"], t["id"]))


# Kill chain derived from the *mapped tactics*, not from loose keywords.
_TACTIC_TO_STAGE = {
    "Discovery": "Reconnaissance",
    "Initial Access": "Delivery / Exploitation",
    "Execution": "Exploitation",
    "Privilege Escalation": "Exploitation",
    "Defense Evasion": "Weaponization",
    "Persistence": "Installation",
    "Command and Control": "Command & Control",
    "Credential Access": "Actions on Target",
    "Lateral Movement": "Actions on Target",
    "Exfiltration": "Actions on Target",
    "Impact": "Actions on Target",
}
_STAGE_ORDER = ["Reconnaissance", "Weaponization", "Delivery / Exploitation", "Exploitation",
                "Installation", "Command & Control", "Actions on Target"]


def map_killchain(mitre):
    """Same output shape as before: [{stage, active, keywords}], keywords = technique IDs."""
    by_stage = defaultdict(list)
    for t in mitre:
        stage = _TACTIC_TO_STAGE.get(t["tactic"])
        if stage and t["confidence"] != "Low":   # Low-confidence hints do not light up a stage
            by_stage[stage].append(t["id"])
    return [{"stage": s, "active": s in by_stage, "keywords": sorted(set(by_stage.get(s, [])))}
            for s in _STAGE_ORDER]


# ══ self-test ═══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    import json
    events = [{"sourceip": "203.0.113.9", "destinationip": "10.0.0.5", "destinationport": 22,
               "event_name": "SSH Login Failed", "cat_name": "Authentication", "username": "root"}
              for _ in range(60)]
    events.append({"sourceip": "203.0.113.9", "destinationip": "10.0.0.5", "destinationport": 22,
                   "event_name": "SSH Login Succeeded", "cat_name": "Authentication", "username": "root"})
    events += [{"sourceip": "203.0.113.9", "destinationip": "10.0.0.5", "destinationport": p,
                "event_name": "Firewall Deny"} for p in range(1, 40)]
    flows = [{"sourceip": "10.0.0.5", "destinationip": "45.33.32.156", "destinationport": 4444,
              "sourcebytes": 300 * 1024 ** 2}]
    off = {"description": "Reconnect attempts then antivirus scan completed", "categories": []}
    res = map_mitre(off, events, flows, [], {}, [], "")
    print(json.dumps([{k: t[k] for k in ("id", "name", "confidence", "score")} for t in res], indent=1))
    ids = {t["id"] for t in res}
    assert {"T1110", "T1046", "T1078", "T1571", "T1048"} <= ids
    assert "T1046" in ids and not any(e["source"] == "offence description"
                                      for t in res for e in t["evidence"]), "keyword false positive!"
    print("OK - 'reconnect'/'antivirus scan' no longer trigger techniques")
    print([s for s in map_killchain(res) if s["active"]])
