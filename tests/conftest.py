"""Fixtures for the cfaccess tests."""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Any
from unittest.mock import patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from homeassistant.core import HomeAssistant
from homeassistant.setup import async_setup_component

from custom_components.cfaccess import CfAccess

ISSUER = "https://team.cloudflareaccess.com"
AUDIENCE = "test-audience"
KID = "test-kid"
CLIENT_ID = "https://example.com/"
REDIRECT_URI = "https://example.com/"
HEADER = "Cf-Access-Jwt-Assertion"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations: None) -> None:
    """Enable loading of custom_components."""


@pytest.fixture(autouse=True)
def clear_jwks_cache() -> None:
    """Every test starts without cached signing keys."""
    CfAccess.CfAccess._jwks.clear()
    CfAccess.CfAccess._locks.clear()


@pytest.fixture(scope="session")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def jwks(aioclient_mock, rsa_key) -> None:
    """Serve the public key at the Cloudflare JWKS endpoint."""
    jwk = RSAAlgorithm.to_jwk(rsa_key.public_key(), as_dict=True)
    jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})
    aioclient_mock.get(f"{ISSUER}/cdn-cgi/access/certs", json={"keys": [jwk]})
    aioclient_mock.get(f"{ISSUER}/cdn-cgi/access/get-identity", status=404)


@pytest.fixture
def make_token(rsa_key):
    """Create a signed Cloudflare Access style JWT."""

    def _make(
        sub: str = "sub-1",
        email: str = "max.mustermann@ben-ing.de",
        *,
        key: Any = None,
        kid: str = KID,
        **overrides: Any,
    ) -> str:
        now = int(time.time())
        claims = {
            "aud": [AUDIENCE],
            "email": email,
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "iss": ISSUER,
            "sub": sub,
            "type": "app",
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key or rsa_key, algorithm="RS256", headers={"kid": kid})

    return _make


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    return verifier, challenge


@pytest.fixture
def setup_integration(hass: HomeAssistant, jwks):
    """Set up http (trusting the local test client as proxy), person and cfaccess."""

    async def _setup(trusted_proxies=("127.0.0.1", "::1"), **conf: Any) -> None:
        assert await async_setup_component(
            hass,
            "http",
            {"http": {"use_x_forwarded_for": True, "trusted_proxies": list(trusted_proxies)}},
        )
        assert await async_setup_component(hass, "auth", {})
        assert await async_setup_component(hass, "person", {})
        # The frontend package is not installed in tests
        hass.config.components.add("frontend")
        config = {"issuer": ISSUER, "audience": AUDIENCE, **conf}
        with patch("custom_components.cfaccess.add_extra_js_url"):
            assert await async_setup_component(hass, "cfaccess", {"cfaccess": config})
        await hass.async_block_till_done()

    return _setup


@pytest.fixture
async def owner(hass: HomeAssistant):
    """An onboarded instance has an owner."""
    return await hass.auth.async_create_user("Owner")
