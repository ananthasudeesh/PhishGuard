"""Centralized analyzer identifier normalization."""

ANALYZER_ALIASES = {
    "url": "url",
    "url analyzer": "url",
    "email": "email",
    "email analyzer": "email",
    "qr": "qr",
    "qr code": "qr",
    "qr analyzer": "qr",
    "qr code analyzer": "qr",
    "file": "file",
    "file analyzer": "file",
    "social": "social",
    "social media": "social",
    "social analyzer": "social",
    "social media analyzer": "social"
}


def normalize_analyzer(value):

    identifier = " ".join(
        str(value)
        .strip()
        .lower()
        .replace("_", " ")
        .replace("-", " ")
        .split()
    )

    normalized = ANALYZER_ALIASES.get(identifier)

    if normalized is None:
        raise ValueError("Unsupported analyzer.")

    return normalized
