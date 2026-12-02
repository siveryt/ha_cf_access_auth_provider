"""Validation of Cloudflare Access JWTs.

See https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import namedtuple
from typing import Any, Optional

import aiohttp
from jwt import PyJWK, PyJWKSet, PyJWTError
from jwt import decode as decode_jwt
from jwt import get_unverified_header

_LOGGER = logging.getLogger(__name__)

CfAccessAuthenticated = namedtuple(
    "CfAccessAuthenticated", ["expires", "email", "issuer", "subject", "claims"]
)

JWKS_TTL = 600  # seconds
JWKS_MIN_REFRESH_INTERVAL = 30  # seconds, limits refetches triggered by unknown key ids
HTTP_TIMEOUT = aiohttp.ClientTimeout(total=10)
ALGORITHMS = ["RS256"]
LEEWAY = 30  # seconds of clock skew


class CfAccess:
    """Verified authentication via Cloudflare Access reverse proxy headers."""

    # issuer -> (fetched_at, {kid: PyJWK})
    _jwks: dict[str, tuple[float, dict[str, PyJWK]]] = {}
    _locks: dict[str, asyncio.Lock] = {}

    @staticmethod
    async def _fetch_keys(session: aiohttp.ClientSession, issuer: str) -> dict[str, PyJWK]:
        url = f"{issuer}/cdn-cgi/access/certs"
        async with session.get(url, timeout=HTTP_TIMEOUT) as resp:
            resp.raise_for_status()
            jwk_set = PyJWKSet.from_dict(await resp.json(content_type=None))
        return {key.key_id: key for key in jwk_set.keys if key.key_id}

    @staticmethod
    async def signing_key(session: aiohttp.ClientSession, issuer: str, kid: str) -> PyJWK:
        """Return the signing key with id `kid`, (re)fetching the JWKS without blocking."""
        lock = CfAccess._locks.setdefault(issuer, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            fetched_at, keys = CfAccess._jwks.get(issuer, (0.0, {}))
            expired = now - fetched_at > JWKS_TTL
            # Keys are rotated by Cloudflare, so an unknown kid triggers a (rate limited) refetch
            unknown = kid not in keys and now - fetched_at > JWKS_MIN_REFRESH_INTERVAL
            if expired or unknown:
                keys = await CfAccess._fetch_keys(session, issuer)
                CfAccess._jwks[issuer] = (now, keys)
        if kid not in keys:
            raise KeyError("Unknown signing key")
        return keys[kid]

    @staticmethod
    async def check(
        session: aiohttp.ClientSession, token: str, issuer: str, audience: str
    ) -> tuple[Optional[str], Optional[CfAccessAuthenticated]]:
        """Validate signature, issuer, audience and lifetime of the token.

        Returns `(None, CfAccessAuthenticated)` or `(error: str, None)`.
        Never logs the token itself.
        """
        issuer = issuer.rstrip("/")
        try:
            header = get_unverified_header(token)
            if header.get("alg") not in ALGORITHMS:
                return "UnsupportedAlgorithm", None
            key = await CfAccess.signing_key(session, issuer, header.get("kid") or "")
            verified = decode_jwt(
                token,
                key,
                algorithms=ALGORITHMS,
                audience=audience,
                issuer=issuer,
                leeway=LEEWAY,
                options={
                    "verify_signature": True,
                    "require": ["exp", "iss", "aud", "sub", "email"],
                },
            )
        except PyJWTError as err:
            return type(err).__name__, None
        except KeyError:
            return "UnknownSigningKey", None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as err:
            _LOGGER.warning("Could not fetch Cloudflare Access signing keys: %s", type(err).__name__)
            return "JWKSUnavailable", None

        if not isinstance(verified.get("sub"), str) or not verified["sub"]:
            return "InvalidSubject", None
        if not isinstance(verified.get("email"), str) or "@" not in verified["email"]:
            return "InvalidEmail", None

        return None, CfAccessAuthenticated(
            expires=verified["exp"],
            issuer=verified["iss"],
            email=verified["email"],
            subject=verified["sub"],
            claims=verified,
        )

    @staticmethod
    async def get_identity(
        session: aiohttp.ClientSession, token: str, issuer: str
    ) -> Optional[dict[str, Any]]:
        """Fetch the full identity (incl. display name) of the token owner from Cloudflare.

        Best effort, only used when creating a user: returns None on any error.
        See https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/application-token/#user-identity
        """
        url = f"{issuer.rstrip('/')}/cdn-cgi/access/get-identity"
        try:
            async with session.get(
                url, headers={"cookie": f"CF_Authorization={token}"}, timeout=HTTP_TIMEOUT
            ) as resp:
                if resp.status != 200:
                    return None
                identity = await resp.json(content_type=None)
                return identity if isinstance(identity, dict) else None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
            return None
