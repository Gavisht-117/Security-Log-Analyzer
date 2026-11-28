"""Map reference labels (ATT&CK technique IDs and publisher rule names) to one primary ATT&CK tactic."""

# Prefix -> tactic. Techniques that belong to several tactics get the tactic they most often
# represent in these captures (documented choice, not an official one-to-one ATT&CK mapping).
PREFIX_TACTIC = {
    # Reconnaissance
    "T1590": "Reconnaissance", "T1591": "Reconnaissance", "T1592": "Reconnaissance", "T1595": "Reconnaissance",
    "dir_scan_go": "Reconnaissance",
    # Initial Access
    "T1078": "Initial Access", "T1133": "Initial Access", "T1190": "Initial Access",
    "sql_injection_attempt": "Initial Access", "cross_site_scripting": "Initial Access",
    # Execution
    "T1059": "Execution", "T1072": "Execution", "T1204": "Execution", "T1610": "Execution",
    "rce_read_file": "Execution", "rce_shell": "Execution", "remote_code": "Execution",
    # Persistence
    "T1053": "Persistence", "T1543": "Persistence", "T1546": "Persistence", "T1547": "Persistence", "T1525": "Persistence",
    # Privilege Escalation
    "T1548": "Privilege Escalation", "escalate": "Privilege Escalation", "escalated_command": "Privilege Escalation",
    "escalated_sudo_command": "Privilege Escalation", "escalated_sudo_session": "Privilege Escalation",
    "attacker_change_user": "Privilege Escalation",
    # Defense Evasion
    "T1036": "Defense Evasion", "T1070": "Defense Evasion", "T1205": "Defense Evasion", "T1497": "Defense Evasion",
    # Credential Access
    "T1003": "Credential Access", "T1110": "Credential Access", "bruteforce_login_web_attempt": "Credential Access",
    # Discovery
    "T1007": "Discovery", "T1016": "Discovery", "T1018": "Discovery", "T1033": "Discovery", "T1046": "Discovery",
    "T1049": "Discovery", "T1057": "Discovery", "T1069": "Discovery", "T1082": "Discovery", "T1083": "Discovery",
    "T1087": "Discovery", "T1120": "Discovery", "T1201": "Discovery", "T1518": "Discovery", "T1614": "Discovery",
    "T1615": "Discovery",
    # Lateral Movement
    "T1021": "Lateral Movement", "T1210": "Lateral Movement",
    # Command and Control
    "T1071": "Command and Control", "T1105": "Command and Control", "T1219": "Command and Control",
    # Exfiltration / Impact
    "T1041": "Exfiltration", "T1489": "Impact",
}

# When one event carries several labels, the later kill-chain stage wins.
PRIORITY = [
    "Impact", "Exfiltration", "Credential Access", "Privilege Escalation", "Persistence", "Lateral Movement",
    "Command and Control", "Execution", "Defense Evasion", "Initial Access", "Discovery", "Reconnaissance",
]
OTHER = "Other"


def label_tactic(label):
    return PREFIX_TACTIC.get(label) or PREFIX_TACTIC.get(label.split(".")[0])


def primary_tactic(labels):
    """labels: iterable of reference labels, or a '|'-joined key as stored in group['label_counts']."""
    if isinstance(labels, str):
        labels = [part for part in labels.split("|") if part]
    found = {label_tactic(label) for label in labels} - {None}
    for tactic in PRIORITY:
        if tactic in found:
            return tactic
    return OTHER


def tactic_units(groups, splits, families=None):
    """Attack-only (features, tactic, weight, family) units from groups that kept label_counts."""
    from .features import FEATURE_NAMES
    import numpy as np
    values, tactics, weights, fams = [], [], [], []
    for group in groups:
        if group["split"] not in splits or (families and group["log_type"] not in families):
            continue
        per_tactic = {}
        for key, count in group.get("label_counts", {}).items():
            tactic = primary_tactic(key)
            per_tactic[tactic] = per_tactic.get(tactic, 0) + count
        vector = [group["features"][name] for name in FEATURE_NAMES]
        for tactic, count in sorted(per_tactic.items()):
            values.append(vector)
            tactics.append(tactic)
            weights.append(count)
            fams.append(group["log_type"])
    return (np.asarray(values, dtype=float).reshape((-1, len(FEATURE_NAMES))), np.asarray(tactics),
            np.asarray(weights, dtype=float), np.asarray(fams))
