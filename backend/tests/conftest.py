import os
import tempfile
from pathlib import Path

# Configure the environment before the application is imported.
_TMP = Path(tempfile.mkdtemp(prefix="soc-tests-"))
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'bootstrap.db'}"
os.environ["LOG_LEVEL"] = "WARNING"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import build_engine, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.manage import ensure_mentor  # noqa: E402
from app.models import User  # noqa: E402

TEMP_PASSWORD = "Temp-Passw0rd!x"
NEW_PASSWORD = "N3w-Strong-Pass!word"
CLIENT_HEADERS = {"X-SOC-Client": "web"}


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    from app.core.ratelimit import reset_all
    reset_all()
    yield
    reset_all()


# Set TEST_DATABASE_URL (e.g. postgresql://user:pass@127.0.0.1/soc_test) to run the whole suite
# against PostgreSQL instead of a throwaway SQLite file per test.
_PG_URL = os.environ.get("TEST_DATABASE_URL")


def _team_workspace(engine):
    """The migration creates the shared team workspace (id 1); create_all does not."""
    from app.models import Workspace

    with sessionmaker(bind=engine)() as s:
        s.add(Workspace(name="CYBERDEFENSE SOC Team", kind="team"))  # first row -> id 1
        s.commit()


@pytest.fixture
def db_engine(tmp_path):
    if _PG_URL:
        from app.core.config import Settings

        engine = build_engine(Settings(database_url=_PG_URL).database_url)
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        _team_workspace(engine)
        yield engine
        engine.dispose()
        return
    engine = build_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    _team_workspace(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def SessionTesting(db_engine):
    return sessionmaker(bind=db_engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def db(SessionTesting):
    with SessionTesting() as s:
        yield s


@pytest.fixture
def client(SessionTesting):
    def _get_db():
        s = SessionTesting()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _get_db
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def settings():
    return get_settings()


def make_user(db, username="j.analyst", password=TEMP_PASSWORD, must_change=True, **kw) -> User:
    mentor = ensure_mentor(db)
    user = User(
        username=username,
        email=f"{username}@cyberdefense.lab",
        full_name="Test Analyst",
        password_hash=hash_password(password),
        must_change_password=must_change,
        mentor_id=mentor.id,
        **kw,
    )
    db.add(user)
    db.commit()
    return user


def login(client, username="j.analyst", password=TEMP_PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


@pytest.fixture
def active_client(client, db):
    """Logged in, password already changed, onboarding not done."""
    make_user(db, password=NEW_PASSWORD, must_change=False)
    assert login(client, password=NEW_PASSWORD).status_code == 200
    return client


@pytest.fixture
def analyst_client(client, db):
    """Onboarded junior analyst, ready for SOC work endpoints."""
    from app.core.time import utcnow

    make_user(db, password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow())
    assert login(client, password=NEW_PASSWORD).status_code == 200
    return client


def upload(client, content: bytes | str, filename: str, category: str, **form):
    if isinstance(content, str):
        content = content.encode()
    data = {"category": category, **{k: str(v) for k, v in form.items()}}
    return client.post("/api/ingestion/upload", files={"file": (filename, content)}, data=data)


@pytest.fixture
def lead_client(client, db):
    """Onboarded senior analyst on its own TestClient (separate session cookie)."""
    from app.core.time import utcnow

    make_user(db, username="s.lead", password=NEW_PASSWORD, must_change=False, onboarding_completed_at=utcnow(),
              role="senior_analyst")
    with TestClient(app, headers=CLIENT_HEADERS) as c:
        assert login(c, username="s.lead", password=NEW_PASSWORD).status_code == 200
        yield c
