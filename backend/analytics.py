"""SOC investigation analytics engine."""

import json

from collections import Counter
from datetime import datetime, timedelta, timezone

from backend.database import (
    get_connection,
    initialize_database,
)


def get_analytics(db_path=None):

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        rows = connection.execute("""
            SELECT
                analyzer,
                risk_score,
                verdict,
                severity,
                priority,
                status,
                incident_category,
                mitre_techniques,
                created_at
            FROM cases
        """).fetchall()

    cases = [dict(row) for row in rows]

    total = len(cases)

    verdicts = Counter(
        case["verdict"] for case in cases
    )

    statuses = Counter(
        case["status"] for case in cases
    )

    active = sum(
        statuses[status]
        for status in (
            "open",
            "investigating",
            "escalated",
        )
    )

    resolved = (
        statuses["resolved"]
        + statuses["closed"]
    )

    average_risk = (
        round(
            sum(case["risk_score"] for case in cases)
            / total,
            2,
        )
        if total else 0
    )

    distributions = {}

    for field in (
        "analyzer",
        "verdict",
        "severity",
        "priority",
        "status",
        "incident_category",
    ):
        distributions[field] = dict(
            Counter(case[field] for case in cases)
        )

    techniques = Counter()
    technique_names = {}

    for case in cases:

        mapped = json.loads(
            case["mitre_techniques"]
        )

        seen = set()

        for technique in mapped:

            technique_id = technique["technique_id"]

            if technique_id in seen:
                continue

            seen.add(technique_id)

            techniques[technique_id] += 1

            technique_names[technique_id] = (
                technique["name"]
            )

    top_techniques = [
        {
            "technique_id": technique_id,
            "name": technique_names[technique_id],
            "count": count,
        }
        for technique_id, count
        in techniques.most_common(10)
    ]

    today = datetime.now(timezone.utc).date()

    daily_counts = Counter(
        case["created_at"][:10]
        for case in cases
    )

    timeline = []

    for offset in range(29, -1, -1):

        day = (
            today - timedelta(days=offset)
        ).isoformat()

        timeline.append({
            "date": day,
            "count": daily_counts[day],
        })

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "summary": {
            "total_investigations": total,
            "malicious_cases": verdicts["malicious"],
            "suspicious_cases": verdicts["suspicious"],
            "likely_safe_cases": verdicts["likely_safe"],
            "unknown_cases": verdicts["unknown"],
            "active_cases": active,
            "resolved_cases": resolved,
            "average_risk_score": average_risk,
            "resolution_rate": (
                round(resolved / total * 100, 2)
                if total else 0
            ),
        },

        "distributions": distributions,

        "top_mitre_techniques": top_techniques,

        "timeline": timeline,
    }
