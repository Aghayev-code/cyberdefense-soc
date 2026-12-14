"""Networking track of the Learning Center (version 2): 23 roadmap modules of five parts each
(Theory, Knowledge Check, Practical Lab, SOC Scenario, Completion). See track.py for the model and grading,
mods/ for the content and progress.py for gating and XP.

Answers and explanations stay on the server and are returned only in a graded result.
"""
from __future__ import annotations

from app.training.networking.mods.registry import BY_KEY, MODULES
from app.training.networking.track import CATEGORIES

TRACK = "networking"
TITLE = "Networking"

__all__ = ["BY_KEY", "CATEGORIES", "MODULES", "TRACK", "TITLE"]
