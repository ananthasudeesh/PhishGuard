"""MITRE ATT&CK Enterprise technique reference registry."""

TECHNIQUES = {
    "T1566": {
        "name": "Phishing",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
    },
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
    },
    "T1566.003": {
        "name": "Spearphishing via Service",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
    },
    "T1204.001": {
        "name": "Malicious Link",
        "tactic": "Execution",
        "tactic_id": "TA0002",
    },
    "T1204.002": {
        "name": "Malicious File",
        "tactic": "Execution",
        "tactic_id": "TA0002",
    },
    "T1056.003": {
        "name": "Web Portal Capture",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
    },
    "T1036": {
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
    },
}


def get_technique(technique_id):
    technique = TECHNIQUES.get(technique_id)

    if technique is None:
        return None

    return {
        "technique_id": technique_id,
        **technique,
        "reference": (
            "https://attack.mitre.org/techniques/"
            + technique_id.replace(".", "/")
            + "/"
        ),
    }


def list_techniques():
    return [
        get_technique(technique_id)
        for technique_id in TECHNIQUES
    ]
