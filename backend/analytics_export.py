"""Privacy-conscious SOC investigation CSV export."""

import csv
import io

from backend.database import (
    get_connection,
    initialize_database,
)

EXPORT_FIELDS = (
    "case_id",
    "analyzer",
    "risk_score",
    "verdict",
    "confidence",
    "severity",
    "priority",
    "status",
    "incident_category",
    "created_at",
    "updated_at",
)


def safe_cell(value):
    """Reduce spreadsheet formula injection risks."""

    if isinstance(value, str):
        if value.lstrip().startswith(
            ("=", "+", "-", "@")
        ) or value.startswith(("\t", "\r", "\n")):
            return "'" + value

    return value


def export_investigations(db_path=None):

    initialize_database(db_path)

    output = io.StringIO(newline="")

    writer = csv.writer(output)

    writer.writerow(EXPORT_FIELDS)

    with get_connection(db_path) as connection:

        rows = connection.execute("""
            SELECT
                case_id,
                analyzer,
                risk_score,
                verdict,
                confidence,
                severity,
                priority,
                status,
                incident_category,
                created_at,
                updated_at
            FROM cases
            ORDER BY created_at DESC, case_id DESC
        """)

        for row in rows:
            writer.writerow([
                safe_cell(row[field])
                for field in EXPORT_FIELDS
            ])

    return output.getvalue()
