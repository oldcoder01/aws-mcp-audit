from __future__ import annotations
import datetime


def now_iso_utc() -> str:
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
