"""Temporary storage of sanitized analysis results."""

from collections import OrderedDict
from secrets import token_urlsafe
from threading import RLock
from time import monotonic

from phishguard.models import AnalysisResult, Verdict
from phishguard.classification import classify_incident
from backend.case_manager import sanitize_target, create_case

TOKEN_TTL = 900
MAX_INVESTIGATIONS = 500

_store = OrderedDict()
_lock = RLock()


def _remove_expired():

    now = monotonic()

    expired = [
        token
        for token, (expires, result, classification) in _store.items()
        if expires <= now
    ]

    for token in expired:
        _store.pop(token, None)


def register_investigation(result):

    if result.error:
        raise ValueError("Analysis failed.")

    classification = classify_incident(result)

    sanitized = AnalysisResult(
        analyzer=normalize_analyzer(result.analyzer),
        target=sanitize_target(
            normalize_analyzer(result.analyzer),
            result.target
        ),
        score=int(result.score),
        verdict=Verdict(str(result.verdict)),
        confidence=float(result.confidence)
    )

    token = token_urlsafe(32)

    with _lock:

        _remove_expired()

        while len(_store) >= MAX_INVESTIGATIONS:
            _store.popitem(last=False)

        _store[token] = (
            monotonic() + TOKEN_TTL,
            sanitized,
            classification
        )

    return token


def save_investigation(token, db_path=None):

    with _lock:

        _remove_expired()

        entry = _store.get(token)

        if entry is None:
            return None

        _, result, classification = entry

        case = create_case(
            result,
            db_path=db_path,
            target_is_sanitized=True,
            classification=classification
        )

        _store.pop(token, None)

        return case


from backend.analyzer_registry import normalize_analyzer
