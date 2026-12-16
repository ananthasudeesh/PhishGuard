
"""Local phishing intelligence lookup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class PhishTankClient:

    MAX_FEED_SIZE = 100 * 1024 * 1024

    def __init__(
        self,
        feed_path: str | Path,
        *,
        test_mode: bool = True,
    ):
        self.feed_path = Path(feed_path)
        self.test_mode = test_mode
        self.records: dict[str, dict] = {}
        self.error = ""
        self.load_database()

    def load_database(self) -> None:
        self.records.clear()
        self.error = ""

        try:
            if not self.feed_path.is_file():
                self.error = "Phishing database not found"
                return

            if self.feed_path.stat().st_size > self.MAX_FEED_SIZE:
                self.error = "Phishing database exceeds size limit"
                return

            with self.feed_path.open(
                "r", encoding="utf-8"
            ) as file:
                data = json.load(file)

            if not isinstance(data, list):
                self.error = "Invalid database format"
                return

            for record in data:
                if not isinstance(record, dict):
                    continue

                url = record.get("url", "")

                verified = str(
                    record.get("verified", "")
                ).lower() == "yes"

                online = str(
                    record.get("online", "")
                ).lower() == "yes"

                if isinstance(url, str) and url and verified and online:
                    self.records[url.strip()] = record

        except (OSError, ValueError, UnicodeError):
            self.records.clear()
            self.error = "Unable to load phishing database"

    def lookup(self, url: str) -> dict[str, Any]:

        result = {
            "source": (
                "PhishTank Test Dataset"
                if self.test_mode
                else "PhishTank"
            ),
            "test_mode": self.test_mode,
            "found": False,
            "malicious": 0,
            "verified": False,
            "online": False,
            "target": "",
            "phish_id": "",
            "match_type": "exact_url",
            "error": self.error,
        }

        if self.error:
            return result

        record = self.records.get(url.strip())

        if record:
            result.update({
                "found": True,
                "malicious": 0 if self.test_mode else 1,
                "verified": True,
                "online": True,
                "target": record.get("target", ""),
                "phish_id": record.get("phish_id", ""),
            })

        return result

    @property
    def total_records(self) -> int:
        return len(self.records)
