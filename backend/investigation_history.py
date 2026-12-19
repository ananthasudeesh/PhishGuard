"""Filtered SOC investigation history."""

from datetime import date, timedelta

from backend.database import (
    get_connection,
    initialize_database,
)


def get_history(
    analyzer=None,
    verdict=None,
    severity=None,
    status=None,
    category=None,
    start_date=None,
    end_date=None,
    page=1,
    limit=25,
    db_path=None,
):

    if page < 1 or not 1 <= limit <= 100:
        raise ValueError("Invalid pagination.")

    if start_date:
        start_date = date.fromisoformat(start_date)

    if end_date:
        end_date = date.fromisoformat(end_date)

    if start_date and end_date and start_date > end_date:
        raise ValueError("Invalid date range.")

    conditions = []
    parameters = []

    filters = {
        "analyzer": analyzer,
        "verdict": verdict,
        "severity": severity,
        "status": status,
        "incident_category": category,
    }

    for field, value in filters.items():
        if value:
            conditions.append(f"{field} = ?")
            parameters.append(value)

    if start_date:
        conditions.append("created_at >= ?")
        parameters.append(start_date.isoformat())

    if end_date:
        conditions.append("created_at < ?")
        parameters.append(
            (end_date + timedelta(days=1)).isoformat()
        )

    where = (
        " WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    initialize_database(db_path)

    with get_connection(db_path) as connection:

        connection.execute("BEGIN")

        total = connection.execute(
            "SELECT COUNT(*) FROM cases" + where,
            parameters,
        ).fetchone()[0]

        rows = connection.execute(
            """
            SELECT
                case_id,
                analyzer,
                risk_score,
                verdict,
                severity,
                priority,
                status,
                incident_category,
                incident_label,
                created_at,
                updated_at
            FROM cases
            """
            + where
            + """
            ORDER BY created_at DESC, case_id DESC
            LIMIT ? OFFSET ?
            """,
            parameters + [limit, (page - 1) * limit],
        ).fetchall()

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit,
        "investigations": [dict(row) for row in rows],
    }
