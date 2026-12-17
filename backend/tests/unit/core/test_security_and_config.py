"""Unit tests for settings entropy, Argon2id hashing, JWT validation, and proxy IP trust."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.exceptions import AuthenticationError
from app.core.rate_limit import resolve_client_ip
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def _make_settings(**overrides) -> Settings:
    base = {
        "app_env": "test",
        "allow_non_postgres_db": False,
        "database_url": "postgresql+psycopg://user:pass@localhost:5432/vaultguard",
        "jwt_secret_key": "0123456789abcdef0123456789abcdef",
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


def test_argon2_hash_and_verify():
    hashed = hash_password("StrongPass!2026")
    assert hashed != "StrongPass!2026"
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongPass!2026", hashed) is True
    assert verify_password("WrongPass!2026", hashed) is False


def test_jwt_roundtrip_and_expiry():
    settings = _make_settings()
    token, ttl = create_access_token(subject="user-123", role="analyst", settings=settings)
    assert ttl == settings.access_token_expire_minutes * 60
    payload = decode_access_token(token, settings)
    assert payload["sub"] == "user-123"
    assert payload["role"] == "analyst"
    assert payload["type"] == "access"

    expired, _ = create_access_token(
        subject="user-123",
        role="analyst",
        settings=settings,
        expires_delta=timedelta(seconds=-10),
    )
    with pytest.raises(AuthenticationError):
        decode_access_token(expired, settings)


def test_settings_rejects_weak_jwt_secret_and_weak_prod_bootstrap_password():
    with pytest.raises(ValidationError):
        _make_settings(jwt_secret_key="changeme")

    # Repeated-character low-entropy JWT key must be rejected outside test mode
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            database_url="postgresql+psycopg://user:pass@localhost:5432/vaultguard",
            jwt_secret_key="x" * 64,
            cors_allowed_origins="https://vaultguard.vercel.app",
        )

    # Weak bootstrap admin password must be rejected outside test mode
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            database_url="postgresql+psycopg://user:pass@localhost:5432/vaultguard",
            jwt_secret_key="0123456789abcdefABCDEF!@#$%^&*()9876",
            cors_allowed_origins="https://vaultguard.vercel.app",
            bootstrap_admin_email="admin@vaultguard.dev",
            bootstrap_admin_password="password123",
        )


def test_settings_requires_postgresql_outside_test_mode():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            allow_non_postgres_db=False,
            database_url="sqlite:///./nope.db",
            jwt_secret_key="0123456789abcdefABCDEF!@#$%^&*()9876",
            cors_allowed_origins="https://vaultguard.vercel.app",
        )


def test_settings_normalizes_postgres_scheme_and_hardens_prod_cors():
    s = Settings(
        _env_file=None,
        app_env="production",
        database_url="postgres://user:pass@host:5432/vaultguard",
        jwt_secret_key="0123456789abcdefABCDEF!@#$%^&*()9876",
        cors_allowed_origins="https://vaultguard.vercel.app",
        bootstrap_admin_email="admin@vaultguard.dev",
        bootstrap_admin_password="V@ultGu4rd!2026#Prod",
    )
    assert s.database_url.startswith("postgresql+psycopg://")

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            database_url="postgresql+psycopg://user:pass@host:5432/vaultguard",
            jwt_secret_key="0123456789abcdefABCDEF!@#$%^&*()9876",
            cors_allowed_origins="*",
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            database_url="postgresql+psycopg://user:pass@host:5432/vaultguard",
            jwt_secret_key="0123456789abcdefABCDEF!@#$%^&*()9876",
            cors_allowed_origins="http://insecure.example.com",
        )


def test_trusted_proxy_client_ip_resolution_blocks_xff_spoofing():
    # Direct connection from an UNTRUSTED public client cannot spoof X-Forwarded-For
    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.44"),
        headers={"x-forwarded-for": "203.0.113.99"},
    )
    assert resolve_client_ip(untrusted_req, "10.0.0.0/8,127.0.0.1") == "198.51.100.44"

    # Connection through Render private proxy strips proxy hops right-to-left, ignoring attacker-prepended IP
    proxied_req = SimpleNamespace(
        client=SimpleNamespace(host="10.20.30.40"),
        headers={"x-forwarded-for": "1.1.1.1, 203.0.113.55, 10.20.30.41"},
    )
    assert resolve_client_ip(proxied_req, "10.0.0.0/8,127.0.0.1") == "203.0.113.55"
