import pytest
from pydantic import ValidationError
from app.schemas.base import UserBase, PasswordMixin, UserCreate, UserLogin


def test_user_base_valid():
    """Test UserBase with valid data."""
    data = {
        "first_name": "John",
        "last_name": "Doe",
        "email": "john.doe@example.com",
        "username": "johndoe",
    }
    user = UserBase(**data)
    assert user.first_name == "John"
    assert user.email == "john.doe@example.com"


def test_user_base_invalid_email():
    """Test UserBase with invalid email."""
    data = {
        "first_name": "John",
        "last_name": "Doe",
        "email": "invalid-email",
        "username": "johndoe",
    }
    with pytest.raises(ValidationError):
        UserBase(**data)


def test_password_mixin_valid():
    """Test PasswordMixin with valid password."""
    data = {"password": "SecurePass123"}
    password_mixin = PasswordMixin(**data)
    assert password_mixin.password == "SecurePass123"


def test_password_mixin_invalid_short_password():
    """Test PasswordMixin with short password."""
    data = {"password": "short"}
    with pytest.raises(ValidationError):
        PasswordMixin(**data)


def test_password_mixin_no_uppercase():
    """Test PasswordMixin with no uppercase letter."""
    data = {"password": "lowercase1"}
    with pytest.raises(ValidationError, match="Password must contain at least one uppercase letter"):
        PasswordMixin(**data)


def test_password_mixin_no_lowercase():
    """Test PasswordMixin with no lowercase letter."""
    data = {"password": "UPPERCASE1"}
    with pytest.raises(ValidationError, match="Password must contain at least one lowercase letter"):
        PasswordMixin(**data)


def test_password_mixin_no_digit():
    """Test PasswordMixin with no digit."""
    data = {"password": "NoDigitsHere"}
    with pytest.raises(ValidationError, match="Password must contain at least one digit"):
        PasswordMixin(**data)


def test_user_create_valid():
    """Test UserCreate with valid data."""
    data = {
        "first_name": "John",
        "last_name": "Doe",
        "email": "john.doe@example.com",
        "username": "johndoe",
        "password": "SecurePass123",
    }
    user_create = UserCreate(**data)
    assert user_create.username == "johndoe"
    assert user_create.password == "SecurePass123"


def test_user_create_invalid_password():
    """Test UserCreate with invalid password."""
    data = {
        "first_name": "John",
        "last_name": "Doe",
        "email": "john.doe@example.com",
        "username": "johndoe",
        "password": "short",
    }
    with pytest.raises(ValidationError):
        UserCreate(**data)


def test_user_login_valid():
    """Test UserLogin with valid data."""
    data = {"username": "johndoe", "password": "SecurePass123"}
    user_login = UserLogin(**data)
    assert user_login.username == "johndoe"


def test_user_login_invalid_username():
    """Test UserLogin with short username."""
    data = {"username": "jd", "password": "SecurePass123"}
    with pytest.raises(ValidationError):
        UserLogin(**data)


def test_user_login_invalid_password():
    """Test UserLogin with invalid password."""
    data = {"username": "johndoe", "password": "short"}
    with pytest.raises(ValidationError):
        UserLogin(**data)

# ======================================================================================
# Extra coverage tests (appended)
# ======================================================================================
from app.schemas.user import PasswordUpdate as CovPasswordUpdate
from app.schemas.user import UserCreate as CovUserCreate

COV_USER_FIELDS = {
    "first_name": "Ada",
    "last_name": "Lovelace",
    "email": "ada@example.com",
    "username": "adalovelace",
}


def test_cov_user_create_valid():
    user = CovUserCreate(**COV_USER_FIELDS, password="SecurePass123!", confirm_password="SecurePass123!")
    assert user.username == "adalovelace"


def test_cov_user_create_password_mismatch():
    with pytest.raises(ValidationError, match="do not match"):
        CovUserCreate(**COV_USER_FIELDS, password="SecurePass123!", confirm_password="Different123!")


@pytest.mark.parametrize(
    "password, message",
    [
        ("securepass123!", "uppercase"),
        ("SECUREPASS123!", "lowercase"),
        ("SecurePass!!!!", "digit"),
        ("SecurePass1234", "special"),
    ],
)
def test_cov_user_create_weak_password(password, message):
    with pytest.raises(ValidationError, match=message):
        CovUserCreate(**COV_USER_FIELDS, password=password, confirm_password=password)


def test_cov_password_update_valid():
    update = CovPasswordUpdate(
        current_password="OldPass123!",
        new_password="NewPass123!",
        confirm_new_password="NewPass123!",
    )
    assert update.new_password == "NewPass123!"


def test_cov_password_update_confirmation_mismatch():
    with pytest.raises(ValidationError, match="do not match"):
        CovPasswordUpdate(
            current_password="OldPass123!",
            new_password="NewPass123!",
            confirm_new_password="Another123!",
        )


def test_cov_password_update_same_as_current():
    with pytest.raises(ValidationError, match="different"):
        CovPasswordUpdate(
            current_password="OldPass123!",
            new_password="OldPass123!",
            confirm_new_password="OldPass123!",
        )