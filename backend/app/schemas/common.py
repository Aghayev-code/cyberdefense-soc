import re
import unicodedata
from functools import lru_cache
from typing import Annotated, Literal
from zoneinfo import available_timezones

from pydantic import AfterValidator, BaseModel, ConfigDict

ExperienceLevel = Literal["new_to_it", "it_background", "security_student", "some_soc_experience"]
ExplanationLanguage = Literal["az", "en"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


@lru_cache
def _timezones() -> frozenset[str]:
    return frozenset(available_timezones())


def _validate_timezone(v: str) -> str:
    if v not in _timezones():
        raise ValueError("Unknown IANA timezone")
    return v


_NAME_RE = re.compile(r"^[^\W\d_]+(?:[ '\-.][^\W\d_]+)*\.?$", re.UNICODE)


def _validate_full_name(v: str) -> str:
    v = unicodedata.normalize("NFC", " ".join(v.split()))
    if not 2 <= len(v) <= 120:
        raise ValueError("Full name must be between 2 and 120 characters")
    if not _NAME_RE.match(v):
        raise ValueError("Full name may contain letters, spaces, apostrophes, hyphens and dots only")
    return v


TimezoneName = Annotated[str, AfterValidator(_validate_timezone)]
FullName = Annotated[str, AfterValidator(_validate_full_name)]
