# tests/conftest.py
import logging
import socket
import threading
import time
from contextlib import contextmanager
from typing import Dict, Generator, List

import pytest
import requests
import uvicorn
from faker import Faker
from playwright.sync_api import Browser, sync_playwright
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database import Base, get_engine, get_sessionmaker
from app.models.user import User  # also registers the Calculation model on Base

# ======================================================================================
# Logging Configuration
# ======================================================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# ======================================================================================
# Database Configuration
# ======================================================================================
fake = Faker()
Faker.seed(12345)

settings = get_settings()

# Tests always use TEST_DATABASE_URL so the development database is never dropped.
test_engine = get_engine(database_url=settings.TEST_DATABASE_URL)
TestingSessionLocal = get_sessionmaker(engine=test_engine)


# ======================================================================================
# Helper Functions
# ======================================================================================
def create_fake_user() -> Dict[str, str]:
    """Generate a dictionary of fake user data for testing."""
    return {
        "first_name": fake.first_name(),
        "last_name": fake.last_name(),
        "email": fake.unique.email(),
        "username": fake.unique.user_name(),
        "password": fake.password(length=12),
    }


@contextmanager
def managed_db_session():
    """Context manager for safe database session handling."""
    session = TestingSessionLocal()
    try:
        yield session
    except SQLAlchemyError as e:
        logger.error(f"Database error: {str(e)}")
        session.rollback()
        raise
    finally:
        session.close()


def ensure_test_database_exists(database_url: str) -> None:
    """Create the test database if it does not exist yet."""
    url = make_url(database_url)
    admin_engine = create_engine(
        url.set(database="postgres"), isolation_level="AUTOCOMMIT"
    )
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": url.database},
            ).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{url.database}"'))
                logger.info(f"Created test database '{url.database}'.")
    finally:
        admin_engine.dispose()


# ======================================================================================
# Server Startup / Healthcheck
# ======================================================================================
class ServerStartupError(Exception):
    """Raised when the test server fails to start properly."""
    pass


def wait_for_server(url: str, timeout: int = 30, process=None) -> bool:
    """
    Poll `url` until it returns 200 or the timeout is hit. If a subprocess is
    given and it exits early, stop waiting immediately.
    """
    start_time = time.time()
    while (time.time() - start_time) < timeout:
        if process is not None and process.poll() is not None:
            return False
        try:
            if requests.get(url, timeout=2).status_code == 200:
                return True
        except requests.exceptions.RequestException:
            pass
        time.sleep(0.5)
    return False


# ======================================================================================
# Database Fixtures
# ======================================================================================
@pytest.fixture(scope="session", autouse=True)
def setup_test_database(request):
    """
    Create a clean schema in the TEST database before the session starts, and drop
    it afterwards unless --preserve-db is provided.
    """
    if settings.TEST_DATABASE_URL == settings.DATABASE_URL:
        raise RuntimeError(
            "TEST_DATABASE_URL must differ from DATABASE_URL, otherwise the tests "
            "would wipe your development database."
        )

    logger.info("Setting up test database...")
    try:
        ensure_test_database_exists(settings.TEST_DATABASE_URL)
        Base.metadata.drop_all(bind=test_engine)
        Base.metadata.create_all(bind=test_engine)
        logger.info("Test database initialized.")
    except Exception as e:
        logger.error(f"Error setting up test database: {str(e)}")
        raise

    yield  # Tests run after this

    if not request.config.getoption("--preserve-db"):
        logger.info("Dropping test database tables...")
        Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """
    Provide a test-scoped database session. Commits after a successful test;
    rolls back if an exception occurs.
    """
    session = TestingSessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ======================================================================================
# Test Data Fixtures
# ======================================================================================
@pytest.fixture
def fake_user_data() -> Dict[str, str]:
    """Provide fake user data."""
    return create_fake_user()


@pytest.fixture
def test_user(db_session: Session) -> User:
    """Create and return a single test user in the database."""
    user_data = create_fake_user()
    user = User(**user_data)
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    logger.info(f"Created test user ID: {user.id}")
    return user


@pytest.fixture
def seed_users(db_session: Session, request) -> List[User]:
    """
    Seed multiple test users in the database. By default, 5 users are created
    unless a 'param' value is provided (e.g., via @pytest.mark.parametrize).
    """
    num_users = getattr(request, "param", 5)
    users = [User(**create_fake_user()) for _ in range(num_users)]
    db_session.add_all(users)
    db_session.commit()
    logger.info(f"Seeded {len(users)} users.")
    return users


# ======================================================================================
# FastAPI Server Fixture
# ======================================================================================
def find_available_port() -> int:
    """Find an available port for the test server by binding to port 0."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def fastapi_server():
    """
    Run the FastAPI app in a background thread INSIDE the pytest process, pointed at
    the TEST database.

    Running it in-process (instead of a uvicorn subprocess) lets pytest-cov measure
    app/main.py and the code behind every endpoint. A subprocess is invisible to
    coverage, which is why main.py showed 0%.
    """
    import app.main as main_module

    base_port = 8000
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", base_port)) == 0:
            base_port = find_available_port()

    server_url = f"http://127.0.0.1:{base_port}/"
    logger.info(f"Starting FastAPI server on port {base_port}...")

    # Point the app at the test database while the server is running.
    # get_db() reads SessionLocal from its own module's globals, so patch that dict
    # directly (test_database.py reloads app.database, so importing it by name is
    # not reliable).
    db_globals = main_module.get_db.__globals__
    original_session_local = db_globals["SessionLocal"]
    original_engine = main_module.engine
    db_globals["SessionLocal"] = TestingSessionLocal  # used by get_db()
    main_module.engine = test_engine                  # used by the lifespan handler

    def _restore():
        db_globals["SessionLocal"] = original_session_local
        main_module.engine = original_engine

    config = uvicorn.Config(
        "app.main:app", host="127.0.0.1", port=base_port, log_level="warning"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    health_url = f"{server_url}health"
    if not wait_for_server(health_url, timeout=30):
        server.should_exit = True
        thread.join(timeout=5)
        _restore()
        raise ServerStartupError(f"Failed to start test server on {health_url}")

    logger.info(f"Test server running on {server_url}.")
    yield server_url

    logger.info("Stopping test server...")
    server.should_exit = True
    thread.join(timeout=10)
    _restore()
    logger.info("Test server stopped.")


# ======================================================================================
# Playwright Fixtures for UI Testing
# ======================================================================================
@pytest.fixture(scope="session")
def browser_context():
    """Provide a Playwright browser for UI tests (session-scoped)."""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        logger.info("Playwright browser launched.")
        try:
            yield browser
        finally:
            logger.info("Closing Playwright browser.")
            browser.close()


@pytest.fixture
def page(browser_context: Browser):
    """
    Provide a new browser page for each test, with a standard viewport.
    Closes the page and context after each test.
    """
    context = browser_context.new_context(
        viewport={"width": 1920, "height": 1080},
        ignore_https_errors=True,
    )
    page = context.new_page()
    logger.info("New browser page created.")
    try:
        yield page
    finally:
        logger.info("Closing browser page and context.")
        page.close()
        context.close()


# ======================================================================================
# Pytest Command-Line Options
# ======================================================================================
def pytest_addoption(parser):
    """
    Add custom command line options:
      --preserve-db : Keep test database after tests
      --run-slow    : Run tests marked as 'slow'
    """
    parser.addoption("--preserve-db", action="store_true", help="Keep test database after tests")
    parser.addoption("--run-slow", action="store_true", help="Run tests marked as slow")


def pytest_collection_modifyitems(config, items):
    """Skip tests marked as 'slow' unless --run-slow is specified."""
    if not config.getoption("--run-slow"):
        skip_slow = pytest.mark.skip(reason="use --run-slow to run")
        for item in items:
            if "slow" in item.keywords:
                item.add_marker(skip_slow)