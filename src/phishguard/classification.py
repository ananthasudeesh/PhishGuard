"""Evidence-based incident classification."""

import re

from .mitre import get_technique
from .scoring import unique_signals


CREDENTIAL_SIGNALS = {
    "url.financial_credential_context",
    "email.password_form",
}

IMPERSONATION_SIGNALS = {
    "url.brand_lookalike",
    "url.brand_subdomain",
    "email.display_name_spoof",
    "email.lookalike_domain",
    "email.link_brand_mismatch",
    "social.brand_impersonation",
}

FILE_SIGNALS = {
    "file.dangerous_extension",
    "file.double_extension",
    "file.executable",
    "file.ole_macro",
    "file.ooxml_macro",
    "file.html_smuggling",
    "file.archive_executable",
}

LINK_SIGNALS = {
    "url.brand_lookalike",
    "url.brand_subdomain",
    "url.financial_credential_context",
    "url.executable_download",
    "email.link_lookalike",
    "email.link_brand_mismatch",
}


def normalize_signal_id(signal_id):
    return re.sub(
        r"^(email|qr|social)\.url_\d+\.",
        "",
        signal_id,
    )


def classify_incident(result):
    verdict = str(result.verdict)

    if result.error or verdict == "unknown":
        return {
            "category": "inconclusive",
            "label": "Inconclusive Analysis",
            "mitre_techniques": [],
            "recommendations": [
                "Request further manual investigation."
            ],
        }

    signals = {
        normalize_signal_id(signal.id)
        for signal in unique_signals(result.signals)
        if signal.weight * signal.confidence > 0
    }

    credentials = signals & CREDENTIAL_SIGNALS
    impersonation = signals & IMPERSONATION_SIGNALS
    files = signals & FILE_SIGNALS
    links = signals & LINK_SIGNALS

    mappings = {}
    recommendations = []

    def add_mapping(technique_id, evidence):
        technique = get_technique(technique_id)

        if technique and evidence:
            mappings[technique_id] = {
                **technique,
                "assessment": "potential",
                "evidence_signal_ids": sorted(evidence),
            }

    if verdict == "likely_safe":
        category = "low_risk"
        label = "Low Risk Investigation"

        recommendations.append(
            "Verify unexpected content before trusting it."
        )

    elif credentials:
        category = "credential_phishing"
        label = "Suspected Credential Phishing"

        add_mapping("T1056.003", credentials)

        recommendations.extend([
            "Verify the destination through official channels.",
            "Review authentication logs if exposure is suspected.",
            "Check for unauthorized account activity.",
        ])

    elif files:
        category = "suspicious_file"
        label = "Suspicious File or Attachment"

        recommendations.extend([
            "Do not execute the suspicious file.",
            "Review file hashes and endpoint telemetry.",
            "Check whether the file was opened or executed.",
        ])

    elif impersonation:
        category = "impersonation"
        label = "Suspected Brand or Identity Impersonation"

        recommendations.extend([
            "Verify the sender or account identity.",
            "Review the impersonated organization's official domain.",
        ])

    elif links:
        category = "suspicious_link"
        label = "Suspicious Link Investigation"

        recommendations.extend([
            "Review DNS and proxy logs.",
            "Verify destination reputation.",
        ])

    else:
        category = "suspicious_activity"
        label = "Suspicious Activity"

        recommendations.append(
            "Review available evidence and investigate manually."
        )

    if verdict in {"suspicious", "malicious"}:
        analyzer = str(result.analyzer).strip().lower()

        if analyzer in {"email", "email analyzer"}:
            add_mapping("T1566.002", links)

        if analyzer in {
            "social", "social media",
            "social media analyzer"
        }:
            add_mapping(
                "T1566.003",
                impersonation & {"social.brand_impersonation"}
                if links else set(),
            )

        add_mapping(
            "T1036",
            files & {"file.double_extension"},
        )

    return {
        "category": category,
        "label": label,
        "mitre_techniques": list(mappings.values()),
        "recommendations": recommendations,
        "disclaimer": (
            "Technique mappings represent potential behavior, "
            "not confirmed attacker execution or compromise."
        ),
    }
