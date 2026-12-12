from datetime import datetime

from sqlalchemy import ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.db.base import Base
from app.db.types import UTCDateTime


class OnboardingStepCompletion(Base):
    __tablename__ = "onboarding_step_completions"
    __table_args__ = (UniqueConstraint("user_id", "step_key", name="uq_onboarding_user_step"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    step_key: Mapped[str] = mapped_column(String(48))
    completed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
