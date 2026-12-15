"""Networking track view of the shared learning-track engine (kept so existing imports keep working)."""
from __future__ import annotations

from app.training.tracks.engine import *  # noqa: F401,F403
from app.training.tracks.engine import (  # noqa: F401  (private helpers used by tests and older code)
    _packet, _pt, _question, _seed, _shuffled, _task,
)

CATEGORIES = (
    ("basics", "I. Əsaslar"),
    ("ip", "II. IP və Routing"),
    ("services", "III. Şəbəkə xidmətləri"),
    ("enterprise", "IV. Şirkət şəbəkəsi"),
    ("soc", "V. Təhlükəsizlik və SOC"),
)


