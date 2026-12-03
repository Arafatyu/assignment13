# tests/integration/test_user_auth.py

import pytest
from uuid import UUID
import pydantic_core
from sqlalchemy.exc import IntegrityError
from app.models.user import User

def test_password_hashing(db_session, fake_user_data):
    """Test password hashing and verification functionality"""
    original_password = "TestPass123"  # Use known password for test
    hashed = User.hash_password(original_password)
    
    user = User(
        first_name=fake_user_data['first_name'],
        last_name=fake_user_data['last_name'],
        email=fake_user_data['email'],
        username=fake_user_data['username'],
        password=hashed
    )
    
    assert user.verify_password(original_password) is True
    assert user.verify_password("WrongPass123") is False
    assert hashed != original_password

def test_user_registration(db_session, fake_user_data):
    """Test user registration process"""
    fake_user_data['password'] = "TestPass123"
    
    user = User.register(db_session, fake_user_data)
    db_session.commit()
    
    assert user.first_name == fake_user_data['first_name']
    assert user.last_name == fake_user_data['last_name']
    assert user.email == fake_user_data['email']
    assert user.username == fake_user_data['username']
    assert user.is_active is True
    assert user.is_verified is False
    assert user.verify_password("TestPass123") is True

def test_duplicate_user_registration(db_session):
    """Test registration with duplicate email/username"""
    # First user data
    user1_data = {
        "first_name": "Test",
        "last_name": "User1",
        "email": "unique.test@example.com",
        "username": "uniqueuser1",
        "password": "TestPass123"
    }
    
    # Second user data with same email
    user2_data = {
        "first_name": "Test",
        "last_name": "User2",
        "email": "unique.test@example.com",  # Same email
        "username": "uniqueuser2",
        "password": "TestPass123"
    }
    
    # Register first user
    first_user = User.register(db_session, user1_data)
    db_session.commit()
    db_session.refresh(first_user)
    
    # Try to register second user with same email
    with pytest.raises(ValueError, match="Username or email already exists"):
        User.register(db_session, user2_data)

def test_user_authentication(db_session, fake_user_data):
    """Test user authentication and token generation"""
    # Use fake_user_data from fixture
    fake_user_data['password'] = "TestPass123"
    user = User.register(db_session, fake_user_data)
    db_session.commit()
    
    # Test successful authentication
    auth_result = User.authenticate(
        db_session,
        fake_user_data['username'],
        "TestPass123"
    )
    
    assert auth_result is not None
    assert "access_token" in auth_result
    assert "token_type" in auth_result
    assert auth_result["token_type"] == "bearer"
    assert "user" in auth_result

def test_user_last_login_update(db_session, fake_user_data):
    """Test that last_login is updated on authentication"""
    fake_user_data['password'] = "TestPass123"
    user = User.register(db_session, fake_user_data)
    db_session.commit()
    
    # Authenticate and check last_login
    assert user.last_login is None
    auth_result = User.authenticate(db_session, fake_user_data['username'], "TestPass123")
    db_session.refresh(user)
    assert user.last_login is not None

def test_unique_email_username(db_session):
    """Test uniqueness constraints for email and username"""
    # Create first user with specific test data
    user1_data = {
        "first_name": "Test",
        "last_name": "User1",
        "email": "unique_test@example.com",
        "username": "uniqueuser",
        "password": "TestPass123"
    }
    
    # Register and commit first user
    User.register(db_session, user1_data)
    db_session.commit()
    
    # Try to create user with same email
    user2_data = {
        "first_name": "Test",
        "last_name": "User2",
        "email": "unique_test@example.com",  # Same email
        "username": "differentuser",
        "password": "TestPass123"
    }
    
    with pytest.raises(ValueError, match="Username or email already exists"):
        User.register(db_session, user2_data)

def test_short_password_registration(db_session):
    """Test that registration fails with a short password"""
    # Prepare test data with a 5-character password
    test_data = {
        "first_name": "Password",
        "last_name": "Test",
        "email": "short.pass@example.com",
        "username": "shortpass",
        "password": "Shor1"  # 5 characters, should fail
    }
    
    # Attempt registration with short password
    with pytest.raises(ValueError, match="Password must be at least 6 characters long"):
        User.register(db_session, test_data)

def test_invalid_token():
    """Test that invalid tokens are rejected"""
    invalid_token = "invalid.token.string"
    result = User.verify_token(invalid_token)
    assert result is None

def test_token_creation_and_verification(db_session, fake_user_data):
    """Test token creation and verification"""
    fake_user_data['password'] = "TestPass123"
    user = User.register(db_session, fake_user_data)
    db_session.commit()
    
    # Create token
    token = User.create_access_token({"sub": str(user.id)})
    
    # Verify token
    decoded_user_id = User.verify_token(token)
    assert decoded_user_id == user.id

def test_authenticate_with_email(db_session, fake_user_data):
    """Test authentication using email instead of username"""
    fake_user_data['password'] = "TestPass123"
    user = User.register(db_session, fake_user_data)
    db_session.commit()
    
    # Test authentication with email
    auth_result = User.authenticate(
        db_session,
        fake_user_data['email'],  # Using email instead of username
        "TestPass123"
    )
    
    assert auth_result is not None
    assert "access_token" in auth_result

def test_user_model_representation(test_user):
    """Test the string representation of User model"""
    expected = f"<User(name={test_user.first_name} {test_user.last_name}, email={test_user.email})>"
    assert str(test_user) == expected

def test_missing_password_registration(db_session):
    """Test that registration fails when no password is provided."""
    test_data = {
        "first_name": "NoPassword",
        "last_name": "Test",
        "email": "no.password@example.com",
        "username": "nopassworduser",
        # Password is missing
    }
    
    # Adjust the expected error message
    with pytest.raises(ValueError, match="Password must be at least 6 characters long"):
        User.register(db_session, test_data)
# ======================================================================================
# Extra coverage tests (appended)
# ======================================================================================
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from jose import jwt as cov_jose_jwt

import app.auth.jwt as cov_auth_jwt
import app.auth.redis as cov_redis_module
from app.auth.jwt import create_token, decode_token, get_current_user
from app.core.config import get_settings
from app.schemas.token import TokenType

cov_settings = get_settings()


class CovFakeRedis:
    def __init__(self):
        self.store = {}

    async def set(self, key, value, ex=None):
        self.store[key] = (value, ex)
        return True

    async def exists(self, key):
        return 1 if key in self.store else 0


@pytest.fixture
def cov_no_blacklist(monkeypatch):
    async def _not_blacklisted(jti):
        return False

    monkeypatch.setattr(cov_auth_jwt, "is_blacklisted", _not_blacklisted)


@pytest.fixture
def cov_reset_redis_cache():
    if hasattr(cov_redis_module.get_redis, "redis"):
        delattr(cov_redis_module.get_redis, "redis")
    yield
    if hasattr(cov_redis_module.get_redis, "redis"):
        delattr(cov_redis_module.get_redis, "redis")


def _cov_manual_token(secret, **claims):
    payload = {
        "sub": "user-1",
        "jti": uuid.uuid4().hex,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        **claims,
    }
    return cov_jose_jwt.encode(payload, secret, algorithm=cov_settings.ALGORITHM)


# ---- create_token --------------------------------------------------------------------
def test_cov_create_token_accepts_uuid_and_custom_expiry():
    user_id = uuid.uuid4()
    token = create_token(user_id, TokenType.ACCESS, expires_delta=timedelta(minutes=5))
    payload = cov_jose_jwt.decode(
        token, cov_settings.JWT_SECRET_KEY, algorithms=[cov_settings.ALGORITHM]
    )
    assert payload["sub"] == str(user_id)
    assert payload["type"] == TokenType.ACCESS.value


def test_cov_create_token_failure_raises_500(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("cannot encode")

    monkeypatch.setattr(cov_auth_jwt.jwt, "encode", boom)
    with pytest.raises(HTTPException) as exc:
        create_token("user-1", TokenType.ACCESS)
    assert exc.value.status_code == 500


# ---- decode_token --------------------------------------------------------------------
def test_cov_decode_token_valid_access_and_refresh(cov_no_blacklist):
    access = create_token("user-1", TokenType.ACCESS)
    refresh = create_token("user-1", TokenType.REFRESH)
    assert asyncio.run(decode_token(access, TokenType.ACCESS))["sub"] == "user-1"
    assert asyncio.run(decode_token(refresh, TokenType.REFRESH))["sub"] == "user-1"


def test_cov_decode_token_wrong_type_is_rejected(cov_no_blacklist):
    token = _cov_manual_token(cov_settings.JWT_SECRET_KEY, type=TokenType.REFRESH.value)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decode_token(token, TokenType.ACCESS))
    assert exc.value.status_code == 401
    assert "type" in exc.value.detail.lower()


def test_cov_decode_token_blacklisted_is_rejected(monkeypatch):
    async def _blacklisted(jti):
        return True

    monkeypatch.setattr(cov_auth_jwt, "is_blacklisted", _blacklisted)
    token = create_token("user-1", TokenType.ACCESS)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decode_token(token, TokenType.ACCESS))
    assert exc.value.status_code == 401
    assert "revoked" in exc.value.detail.lower()


def test_cov_decode_token_expired_is_rejected(cov_no_blacklist):
    token = create_token("user-1", TokenType.ACCESS, expires_delta=timedelta(seconds=-5))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decode_token(token, TokenType.ACCESS))
    assert exc.value.status_code == 401
    assert "expired" in exc.value.detail.lower()


def test_cov_decode_token_garbage_is_rejected(cov_no_blacklist):
    with pytest.raises(HTTPException) as exc:
        asyncio.run(decode_token("not-a-token", TokenType.ACCESS))
    assert exc.value.status_code == 401


# ---- get_current_user (app/auth/jwt.py) ----------------------------------------------
def test_cov_get_current_user_returns_user(db_session, test_user, cov_no_blacklist):
    token = create_token(test_user.id, TokenType.ACCESS)
    user = asyncio.run(get_current_user(token=token, db=db_session))
    assert user.id == test_user.id


def test_cov_get_current_user_unknown_user_is_401(db_session, cov_no_blacklist):
    token = create_token(uuid.uuid4(), TokenType.ACCESS)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_current_user(token=token, db=db_session))
    assert exc.value.status_code == 401


def test_cov_get_current_user_inactive_user_is_401(db_session, test_user, cov_no_blacklist):
    test_user.is_active = False
    db_session.commit()
    token = create_token(test_user.id, TokenType.ACCESS)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_current_user(token=token, db=db_session))
    assert exc.value.status_code == 401


def test_cov_get_current_user_invalid_token_is_401(db_session, cov_no_blacklist):
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_current_user(token="garbage", db=db_session))
    assert exc.value.status_code == 401


# ---- app/auth/redis.py ---------------------------------------------------------------
def test_cov_get_redis_creates_client_once(monkeypatch, cov_reset_redis_cache):
    created = []

    def fake_from_url(url, *args, **kwargs):
        created.append(url)
        return CovFakeRedis()

    monkeypatch.setattr(cov_redis_module.aioredis, "from_url", fake_from_url)
    first = asyncio.run(cov_redis_module.get_redis())
    second = asyncio.run(cov_redis_module.get_redis())
    assert first is second
    assert len(created) == 1


def test_cov_blacklist_add_and_check(monkeypatch):
    fake = CovFakeRedis()

    async def _get_redis():
        return fake

    monkeypatch.setattr(cov_redis_module, "get_redis", _get_redis)
    assert not asyncio.run(cov_redis_module.is_blacklisted("abc"))
    asyncio.run(cov_redis_module.add_to_blacklist("abc", 60))
    assert fake.store["blacklist:abc"] == ("1", 60)
    assert asyncio.run(cov_redis_module.is_blacklisted("abc"))


# ---- User model ----------------------------------------------------------------------
def test_cov_authenticate_unknown_user_returns_none(db_session):
    assert User.authenticate(db_session, "no_such_user_" + uuid.uuid4().hex, "Whatever123!") is None


def test_cov_authenticate_wrong_password_returns_none(db_session):
    suffix = uuid.uuid4().hex[:12]
    User.register(
        db_session,
        {
            "first_name": "Test",
            "last_name": "User",
            "email": f"cov_auth_{suffix}@example.com",
            "username": f"cov_auth_{suffix}",
            "password": "SecurePass123!",
        },
    )
    db_session.commit()
    assert User.authenticate(db_session, f"cov_auth_{suffix}", "WrongPass123!") is None


def test_cov_user_accepts_hashed_password_keyword():
    user = User(hashed_password="abc123hash", username="cov_u1", email="cov_u1@example.com",
                first_name="A", last_name="B")
    assert user.password == "abc123hash"
    assert user.hashed_password == "abc123hash"


def test_cov_user_update_sets_attributes_and_timestamp():
    user = User(password="x", username="cov_u2", email="cov_u2@example.com",
                first_name="A", last_name="B")
    assert user.update(first_name="Grace") is user
    assert user.first_name == "Grace"
    assert user.updated_at is not None


def test_cov_verify_token_edge_cases():
    secret, alg = cov_settings.JWT_SECRET_KEY, cov_settings.ALGORITHM
    user_id = uuid.uuid4()
    no_sub = cov_jose_jwt.encode({"foo": "bar"}, secret, algorithm=alg)
    bad_sub = cov_jose_jwt.encode({"sub": "not-a-uuid"}, secret, algorithm=alg)
    good = cov_jose_jwt.encode({"sub": str(user_id)}, secret, algorithm=alg)
    assert User.verify_token(no_sub) is None
    assert User.verify_token(bad_sub) is None
    assert User.verify_token(good) == user_id
    assert User.verify_token("garbage") is None