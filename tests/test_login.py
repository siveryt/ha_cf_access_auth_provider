"""End-to-end tests through Home Assistant's native /auth/login_flow and /auth/token."""
from __future__ import annotations

import logging

import pytest
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.auth.models import AuthFlowContext
from homeassistant.core import HomeAssistant

from .conftest import AUDIENCE, CLIENT_ID, HEADER, REDIRECT_URI, pkce_pair

PKCE_SUPPORTED = "code_challenge" in AuthFlowContext.__annotations__
HANDLER = ["cfaccess", None]


def users(hass: HomeAssistant):
    return [u for u in hass.auth._store._users.values() if not u.system_generated]


def persons(hass: HomeAssistant):
    data = hass.data["person"]
    collection = data[1] if isinstance(data, tuple) else data.storage_collection
    return collection.async_items()


async def start_flow(client, token: str | None, challenge: str | None = None, handler=None):
    body = {"client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "handler": handler or HANDLER}
    if challenge:
        body.update(
            {"code_challenge": challenge, "code_challenge_method": "S256"}
        )
    headers = {HEADER: token} if token else {}
    resp = await client.post("/auth/login_flow", json=body, headers=headers)
    return resp.status, await resp.json()


async def exchange(client, code: str, verifier: str | None):
    data = {"grant_type": "authorization_code", "client_id": CLIENT_ID, "code": code}
    if verifier:
        data["code_verifier"] = verifier
    resp = await client.post("/auth/token", data=data)
    return resp.status, await resp.json()


async def login(hass, client, token):
    """Full browser login with PKCE (if supported); returns the HA user."""
    verifier, challenge = pkce_pair() if PKCE_SUPPORTED else (None, None)
    status, result = await start_flow(client, token, challenge)
    assert status == 200, result
    assert result["type"] == "create_entry", result
    status, tokens = await exchange(client, result["result"], verifier)
    assert status == 200, tokens
    refresh = hass.auth.async_get_refresh_token_by_token(tokens["refresh_token"])
    return refresh.user


@pytest.mark.skipif(not PKCE_SUPPORTED, reason="Home Assistant without PKCE support")
async def test_pkce_login_and_code_bound_to_challenge(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    await setup_integration(link_existing_users=False, provisioning={"enabled": True})
    client = await hass_client_no_auth()
    verifier, challenge = pkce_pair()

    status, result = await start_flow(client, make_token(), challenge)
    assert status == 200 and result["type"] == "create_entry", result

    # Wrong verifier is rejected and the code is consumed
    status, _ = await exchange(client, result["result"], pkce_pair()[0])
    assert status == 400
    status, _ = await exchange(client, result["result"], verifier)
    assert status == 400

    # Correct verifier works, missing verifier does not
    status, result = await start_flow(client, make_token(), challenge)
    status, _ = await exchange(client, result["result"], None)
    assert status == 400
    status, result = await start_flow(client, make_token(), challenge)
    status, tokens = await exchange(client, result["result"], verifier)
    assert status == 200 and "access_token" in tokens


@pytest.mark.skipif(not PKCE_SUPPORTED, reason="Home Assistant without PKCE support")
async def test_pkce_plain_method_rejected(hass, hass_client_no_auth, setup_integration, make_token):
    await setup_integration()
    client = await hass_client_no_auth()
    body = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "handler": HANDLER,
        "code_challenge": pkce_pair()[1],
        "code_challenge_method": "plain",
    }
    resp = await client.post("/auth/login_flow", json=body, headers={HEADER: make_token()})
    assert resp.status == 400


async def test_jit_provisioning(hass, hass_client_no_auth, setup_integration, owner, make_token):
    await setup_integration(
        provisioning={"enabled": True, "allowed_email_domains": ["ben-ing.de"]}
    )
    client = await hass_client_no_auth()

    user = await login(hass, client, make_token("sub-1", "max.mustermann@ben-ing.de"))
    assert user.name == "Max Mustermann"
    assert [g.id for g in user.groups] == [GROUP_ID_USER]
    assert not user.is_owner and not user.is_admin
    assert not any(c.auth_provider_type == "homeassistant" for c in user.credentials)
    (cred,) = user.credentials
    assert cred.auth_provider_type == "cfaccess"
    assert cred.data["subject"] == "sub-1" and cred.data["issuer"].startswith("https://team.")
    assert [p["user_id"] for p in persons(hass)] == [user.id]

    # Same subject with a changed email: same user, email updated, no new person
    again = await login(hass, client, make_token("sub-1", "max@ben-ing.de"))
    assert again.id == user.id
    assert again.credentials[0].data["email"] == "max@ben-ing.de"
    assert len(users(hass)) == 2 and len(persons(hass)) == 1

    # Display name from token claims
    other = await login(hass, client, make_token("sub-2", "e@ben-ing.de", name="Erika M"))
    assert other.id != user.id and other.name == "Erika M"


async def test_provisioning_admin_and_without_person(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    await setup_integration(
        provisioning={"enabled": True, "default_admin": True, "automatic_person_creation": False}
    )
    user = await login(hass, await hass_client_no_auth(), make_token())
    assert [g.id for g in user.groups] == [GROUP_ID_ADMIN]
    assert persons(hass) == []


@pytest.mark.parametrize(
    ("provisioning", "token_kwargs"),
    [
        ({}, {}),  # disabled by default
        ({"enabled": True, "automatic_user_creation": False}, {}),
        ({"enabled": True, "allowed_email_domains": ["ben-ing.de"]}, {"email": "x@evil.com"}),
    ],
)
async def test_no_provisioning(
    hass, hass_client_no_auth, setup_integration, owner, make_token, provisioning, token_kwargs
):
    await setup_integration(provisioning=provisioning)
    status, result = await start_flow(await hass_client_no_auth(), make_token(**token_kwargs))
    assert result["type"] == "abort"
    assert len(users(hass)) == 1


async def test_no_provisioning_before_onboarding(
    hass, hass_client_no_auth, setup_integration, make_token
):
    """The first user would become owner - never via JIT."""
    await setup_integration(provisioning={"enabled": True})
    _, result = await start_flow(await hass_client_no_auth(), make_token())
    assert result["type"] == "abort"
    assert users(hass) == []


@pytest.mark.parametrize(
    "token_kwargs",
    [
        {"aud": ["other-audience"]},
        {"iss": "https://evil.cloudflareaccess.com"},
        {"exp": 1000},
        {"nbf": 4102444800},
        {"sub": None},
        {"email": None},
        {"kid": "unknown-kid"},
    ],
)
async def test_invalid_tokens_rejected(
    hass, hass_client_no_auth, setup_integration, owner, make_token, token_kwargs
):
    await setup_integration(provisioning={"enabled": True})
    _, result = await start_flow(await hass_client_no_auth(), make_token(**token_kwargs))
    assert result["type"] == "abort"
    assert len(users(hass)) == 1


async def test_foreign_signature_rejected(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    from cryptography.hazmat.primitives.asymmetric import rsa

    await setup_integration(provisioning={"enabled": True})
    foreign = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _, result = await start_flow(await hass_client_no_auth(), make_token(key=foreign))
    assert result["type"] == "abort"
    _, result = await start_flow(await hass_client_no_auth(), "not.a.jwt")
    assert result["type"] == "abort"
    assert len(users(hass)) == 1


async def test_untrusted_proxy_rejected(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    await setup_integration(trusted_proxies=["10.0.0.1"], provisioning={"enabled": True})
    _, result = await start_flow(await hass_client_no_auth(), make_token())
    assert result["type"] == "abort"
    assert len(users(hass)) == 1


async def test_existing_user_not_taken_over_by_email(
    hass, hass_client_no_auth, setup_integration, owner, local_auth, make_token
):
    """Without link_existing_users, an email match must neither log in nor create a duplicate."""
    await setup_integration(provisioning={"enabled": True})
    existing = await hass.auth.async_create_user("Max")
    cred = await local_auth.async_get_or_create_credentials({"username": "max@ben-ing.de"})
    await hass.auth.async_link_user(existing, cred)

    _, result = await start_flow(await hass_client_no_auth(), make_token(email="max@ben-ing.de"))
    assert result["type"] == "abort"
    assert len(users(hass)) == 2


async def test_link_existing_user(
    hass, hass_client_no_auth, setup_integration, owner, local_auth, make_token
):
    await setup_integration(link_existing_users=True)
    existing = await hass.auth.async_create_user("Max")
    cred = await local_auth.async_get_or_create_credentials({"username": "Max@Ben-Ing.de"})
    await hass.auth.async_link_user(existing, cred)
    client = await hass_client_no_auth()

    user = await login(hass, client, make_token("sub-max", "max@ben-ing.de"))
    assert user.id == existing.id
    # Now bound to the subject: another Cloudflare identity with the same email gets nothing
    _, result = await start_flow(client, make_token("sub-other", "max@ben-ing.de"))
    assert result["type"] == "abort"
    # ...but the bound identity still works after an email change
    user = await login(hass, client, make_token("sub-max", "maximilian@ben-ing.de"))
    assert user.id == existing.id


async def test_display_name_is_not_an_identifier(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    await setup_integration(link_existing_users=True)
    await hass.auth.async_create_user("max@ben-ing.de")
    _, result = await start_flow(await hass_client_no_auth(), make_token(email="max@ben-ing.de"))
    assert result["type"] == "abort"


async def test_inactive_user_rejected(
    hass, hass_client_no_auth, setup_integration, owner, make_token
):
    await setup_integration(provisioning={"enabled": True})
    client = await hass_client_no_auth()
    user = await login(hass, client, make_token())
    await hass.auth.async_deactivate_user(user)
    _, result = await start_flow(client, make_token())
    assert result["type"] == "abort"
    assert len(users(hass)) == 2


async def test_native_login_still_works(
    hass, hass_client_no_auth, setup_integration, owner, local_auth
):
    """Without a Cloudflare JWT (e.g. local network), cfaccess aborts and the
    username/password provider keeps working."""
    await setup_integration(provisioning={"enabled": True})
    local_auth.data.add_auth("local", "secret-password")
    client = await hass_client_no_auth()

    _, result = await start_flow(client, None)
    assert result["type"] == "abort"

    _, result = await start_flow(client, None, handler=["homeassistant", None])
    assert result["type"] == "form"
    resp = await client.post(
        f"/auth/login_flow/{result['flow_id']}",
        json={"client_id": CLIENT_ID, "username": "local", "password": "secret-password"},
    )
    result = await resp.json()
    assert result["type"] == "create_entry", result


async def test_identity_endpoint(hass, hass_client_no_auth, setup_integration, make_token):
    await setup_integration()
    client = await hass_client_no_auth()
    resp = await client.get("/api/cfaccess/identity", headers={HEADER: make_token("a")})
    id_a = (await resp.json())["id"]
    resp = await client.get("/api/cfaccess/identity", headers={HEADER: make_token("b")})
    id_b = (await resp.json())["id"]
    resp = await client.get("/api/cfaccess/identity")
    assert (await resp.json())["id"] is None
    assert id_a and id_b and id_a != id_b and "sub" not in id_a


async def test_token_never_logged(
    hass, hass_client_no_auth, setup_integration, owner, make_token, caplog
):
    caplog.set_level(logging.DEBUG)
    await setup_integration(provisioning={"enabled": True})
    client = await hass_client_no_auth()
    token = make_token()
    await login(hass, client, token)
    await start_flow(client, make_token(aud=["wrong"]))
    signature = token.rsplit(".", 1)[1]
    assert signature not in caplog.text
    assert token.split(".")[1] not in caplog.text
    assert AUDIENCE  # config value itself is not secret
