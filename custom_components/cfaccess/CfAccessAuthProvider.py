"""CfAccess Authentication provider.

Get authenticated user from CfAccess signed JWT in header from reverse proxy.

From the CfAccess JWT, we resolve (or, with just-in-time provisioning, create) the matching
HASS user, start a new HASS user session and save the tokens in the browser.

Users are identified by the stable Cloudflare subject id (`sub`) together with the issuer (`iss`).
These are stored in the credentials of this provider, so a changed email address at the
identity provider does not lead to a new user.
"""
import asyncio
import logging
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any, Dict, Optional, cast

from aiohttp.web import Request
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.auth.models import Credentials, User, UserMeta
from homeassistant.auth.providers import AUTH_PROVIDERS, AuthProvider, LoginFlow
from homeassistant.auth.providers.trusted_networks import (
    InvalidAuthError,
    InvalidUserError,
    IPAddress,
)
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.http import current_request

from . import CfAccess

CONF_HEADER = "jwt_header"
DEFAULT_HEADER = "Cf-Access-Jwt-Assertion"
CONF_AUDIENCE = "audience"
CONF_ISSUER = "issuer"
CONF_LINK_EXISTING = "link_existing_users"

CONF_PROVISIONING = "provisioning"
CONF_ENABLED = "enabled"
CONF_AUTO_USER = "automatic_user_creation"
CONF_AUTO_PERSON = "automatic_person_creation"
CONF_ALLOWED_DOMAINS = "allowed_email_domains"
CONF_DEFAULT_ADMIN = "default_admin"

# Keys stored in the credentials of this provider
CRED_ISSUER = "issuer"
CRED_SUBJECT = "subject"
CRED_EMAIL = "email"
CRED_USER_ID = "user_id"

# Keys of the login flow result
RESULT_USER = "user"
RESULT_NAME = "name"

_LOGGER = logging.getLogger(__name__)


@dataclass
class Identity:
    """Verified identity from the Cloudflare Access JWT."""

    issuer: str
    subject: str
    email: str
    name: Optional[str]
    # Raw JWT, only kept to fetch the full identity when provisioning
    token: Optional[str] = field(default=None, repr=False)


def _normalize_issuer(issuer: str) -> str:
    return issuer.rstrip("/")


def _display_name_from_claims(claims: Dict[str, Any]) -> Optional[str]:
    """Pick a display name from (custom) OIDC/SAML claims, if available."""
    sources = [claims]
    if isinstance(claims.get("custom"), dict):
        sources.append(claims["custom"])
    for source in sources:
        name = source.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
        parts = [
            source.get(key)
            for key in ("given_name", "family_name")
            if isinstance(source.get(key), str) and source.get(key).strip()
        ]
        if parts:
            return " ".join(part.strip() for part in parts)
    return None


def _display_name_from_email(email: str) -> str:
    """Fallback: `max.mustermann@example.com` -> `Max Mustermann`."""
    local = email.split("@", 1)[0]
    words = [word for word in local.replace("_", ".").replace("-", ".").split(".") if word]
    return " ".join(word.capitalize() for word in words) or email


def _peer_ip(request: Request) -> Optional[IPAddress]:
    """IP of the TCP peer, i.e. the reverse proxy / cloudflared - not X-Forwarded-For."""
    transport = request.transport
    peername = transport.get_extra_info("peername") if transport else None
    if not peername:
        return None
    try:
        return ip_address(peername[0] if isinstance(peername, (list, tuple)) else peername)
    except ValueError:
        return None


@AUTH_PROVIDERS.register("cfaccess")
class CfAccessAuthProvider(AuthProvider):
    """CfAccess Authentication Provider.

    Allow access to users based on a signed JWT header set by CF Access reverse-proxy.
    """

    DEFAULT_TITLE = "CfAccess Authentication"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Serializes user resolution/creation, so parallel first logins don't create duplicates
        self._provision_lock = asyncio.Lock()

    @property
    def type(self) -> str:
        return "cfaccess"

    @property
    def support_mfa(self) -> bool:
        """CfAccess Authentication Provider does not support HASS MFA."""
        return False

    @property
    def provisioning(self) -> Dict[str, Any]:
        return self.config.get(CONF_PROVISIONING) or {}

    @property
    def provisioning_enabled(self) -> bool:
        return bool(self.provisioning.get(CONF_ENABLED)) and bool(
            self.provisioning.get(CONF_AUTO_USER, True)
        )

    async def async_login_flow(self, context: Optional[Dict]) -> LoginFlow:
        """Return a flow to login.

        The flow is started by Home Assistant's own `/auth/login_flow` view, which does not
        pass the HTTP request. We get it from the `current_request` context variable that
        Home Assistant's HTTP server sets for every request.
        """
        request = current_request.get()
        if request is None:
            _LOGGER.debug("Login flow not started from an HTTP request")
            return HeaderLoginFlow(self, None, None)

        identity = await self.async_identity_from_request(request)
        return HeaderLoginFlow(self, identity, _peer_ip(request))

    async def async_identity_from_request(self, request: Request) -> Optional[Identity]:
        """Validate the CfAccess JWT of the request and return the identity, or None."""
        header_name = self.config.get(CONF_HEADER) or DEFAULT_HEADER
        if request is None or header_name not in request.headers:
            _LOGGER.debug("Request header %s missing", header_name)
            return None

        token = request.headers[header_name]
        err, authenticated = await CfAccess.CfAccess.check(
            session=async_get_clientsession(self.hass),
            token=token,
            issuer=self.config[CONF_ISSUER],
            audience=self.config[CONF_AUDIENCE],
        )
        if err:
            _LOGGER.info("CfAccess Error: %s", err)
            return None

        return Identity(
            issuer=_normalize_issuer(authenticated.issuer),
            subject=authenticated.subject,
            email=authenticated.email,
            name=_display_name_from_claims(authenticated.claims),
            token=token,
        )

    async def async_resolve_display_name(self, identity: Identity) -> str:
        """Display name from the token claims, the Cloudflare identity endpoint or the email."""
        if identity.name:
            return identity.name
        if identity.token:
            full_identity = await CfAccess.CfAccess.get_identity(
                async_get_clientsession(self.hass), identity.token, self.config[CONF_ISSUER]
            )
            if full_identity:
                name = _display_name_from_claims(full_identity)
                if name:
                    return name
        return _display_name_from_email(identity.email)

    def _is_bound(self, user: User) -> bool:
        """Whether the user is already bound to a Cloudflare identity."""
        return any(
            cred.auth_provider_type == self.type
            and cred.auth_provider_id == self.id
            and CRED_SUBJECT in cred.data
            for cred in user.credentials
        )

    @staticmethod
    def _local_usernames(user: User) -> list[str]:
        """Usernames of the user's Home Assistant (username/password) credentials."""
        return [
            cred.data["username"]
            for cred in user.credentials
            if cred.auth_provider_type == "homeassistant"
            and isinstance(cred.data.get("username"), str)
        ]

    async def async_find_email_match(self, identity: Identity) -> Optional[User]:
        """An existing, not yet bound user whose local username equals the email."""
        email = identity.email.casefold()
        for user in await self.store.async_get_users():
            if user.system_generated or self._is_bound(user):
                continue
            if any(name.casefold() == email for name in self._local_usernames(user)):
                return user
        return None

    async def async_find_user(self, identity: Identity) -> Optional[User]:
        """Find the HASS user matching the identity.

        1. Credentials of this provider with matching issuer + subject (stable id)
        2. Only with `link_existing_users`: a user not yet bound to a Cloudflare identity, whose
           Home Assistant username (set by an admin) equals the email. It is bound on login.
        """
        users = [
            user
            for user in await self.store.async_get_users()
            if not user.system_generated
        ]

        for user in users:
            for cred in user.credentials:
                if (
                    cred.auth_provider_type == self.type
                    and cred.auth_provider_id == self.id
                    and cred.data.get(CRED_SUBJECT) == identity.subject
                    and _normalize_issuer(cred.data.get(CRED_ISSUER, "")) == identity.issuer
                ):
                    _LOGGER.debug("Found user %s by subject %s", user.name, identity.subject)
                    return user

        if self.config.get(CONF_LINK_EXISTING, False):
            user = await self.async_find_email_match(identity)
            if user is not None:
                _LOGGER.info(
                    "Linking existing user %s to Cloudflare identity %s",
                    user.name,
                    identity.subject,
                )
                return user

        return None

    def is_email_domain_allowed(self, email: str) -> bool:
        allowed = [
            domain.casefold().lstrip("@") for domain in self.provisioning.get(CONF_ALLOWED_DOMAINS, [])
        ]
        if not allowed:
            return True
        domain = email.rsplit("@", 1)[-1].casefold()
        return domain in allowed

    async def async_may_provision(self, identity: Identity) -> bool:
        """Whether a new user may be created for the identity."""
        if not self.provisioning_enabled:
            _LOGGER.info("No user for %s and provisioning is disabled", identity.email)
            return False
        if not self.is_email_domain_allowed(identity.email):
            _LOGGER.warning(
                "Not provisioning user %s: email domain is not in allowed_email_domains",
                identity.email,
            )
            return False
        if await self.async_find_email_match(identity) is not None:
            # Don't silently create a second account next to an existing one
            _LOGGER.warning(
                "Not provisioning user %s: a Home Assistant user with this username already "
                "exists. Set `link_existing_users: true` to link it to the Cloudflare identity",
                identity.email,
            )
            return False
        users = await self.store.async_get_users()
        if not any(not user.system_generated for user in users):
            # HASS would make the first user the owner. That must be done via onboarding.
            _LOGGER.warning(
                "Not provisioning user %s: Home Assistant has no users yet, finish onboarding first",
                identity.email,
            )
            return False
        return True

    async def async_user_meta_for_credentials(self, credentials: Credentials) -> UserMeta:
        """Return extra user metadata for credentials.

        Only used if HASS has to create the user itself - normally we create and link the user
        in async_get_or_create_credentials already.
        """
        if not self.provisioning_enabled:
            raise InvalidUserError
        default_admin = bool(self.provisioning.get(CONF_DEFAULT_ADMIN, False))
        return UserMeta(
            name=credentials.data.get(CRED_EMAIL),
            is_active=True,
            group=GROUP_ID_ADMIN if default_admin else GROUP_ID_USER,
            local_only=False,
        )

    async def async_get_or_create_credentials(self, flow_result: Dict[str, str]) -> Credentials:
        """Get credentials based on the flow result, creating the user if needed."""
        identity = Identity(
            issuer=flow_result[CRED_ISSUER],
            subject=flow_result[CRED_SUBJECT],
            email=flow_result[CRED_EMAIL],
            name=flow_result.get(RESULT_NAME),
        )

        async with self._provision_lock:
            user = await self.async_find_user(identity)

            if user is None:
                if not await self.async_may_provision(identity):
                    raise InvalidUserError
                user = await self._async_create_user(identity)
            elif flow_result.get(RESULT_USER) and flow_result[RESULT_USER] != user.id:
                # The resolution changed between flow start and finish
                raise InvalidUserError

            return await self._async_get_or_link_credentials(user, identity)

    async def _async_get_or_link_credentials(self, user: User, identity: Identity) -> Credentials:
        for cred in user.credentials:
            if cred.auth_provider_type != self.type or cred.auth_provider_id != self.id:
                continue
            if cred.data.get(CRED_SUBJECT) == identity.subject:
                if cred.data.get(CRED_EMAIL) != identity.email:
                    cred.data[CRED_EMAIL] = identity.email
                    self.store._async_schedule_save()
                return cred
            if CRED_SUBJECT not in cred.data:
                # Upgrade legacy credentials (only {"user_id": ...}) to the stable identity
                cred.data.update(self._credential_data(user, identity))
                self.store._async_schedule_save()
                return cred

        cred = self.async_create_credentials(self._credential_data(user, identity))
        await self.store.async_link_user(user, cred)
        return cred

    @staticmethod
    def _credential_data(user: User, identity: Identity) -> Dict[str, str]:
        return {
            CRED_USER_ID: user.id,
            CRED_ISSUER: identity.issuer,
            CRED_SUBJECT: identity.subject,
            CRED_EMAIL: identity.email,
        }

    async def _async_create_user(self, identity: Identity) -> User:
        default_admin = bool(self.provisioning.get(CONF_DEFAULT_ADMIN, False))
        name = identity.name or _display_name_from_email(identity.email)

        user = await self.hass.auth.async_create_user(
            name,
            group_ids=[GROUP_ID_ADMIN if default_admin else GROUP_ID_USER],
            local_only=False,
        )
        _LOGGER.info(
            "Provisioned new user %s (%s) for %s, admin=%s",
            name,
            user.id,
            identity.email,
            default_admin,
        )

        if self.provisioning.get(CONF_AUTO_PERSON, True):
            await self._async_create_person(name, user)

        return user

    async def _async_create_person(self, name: str, user: User) -> None:
        if "person" not in self.hass.config.components:
            _LOGGER.warning("person integration is not loaded, not creating a person for %s", name)
            return
        # pylint: disable-next=import-outside-toplevel
        from homeassistant.components.person import async_create_person

        try:
            await async_create_person(self.hass, name, user_id=user.id)
            _LOGGER.info("Created person %s for user %s", name, user.id)
        except Exception:  # pylint: disable=broad-except
            # The login must not fail just because the person could not be created
            _LOGGER.exception("Could not create person for user %s", user.id)

    @callback
    def async_validate_access(self, ip_addr: Optional[IPAddress]) -> None:
        """Make sure the access is from trusted_proxies.

        Raise InvalidAuthError if not.
        Raise InvalidAuthError if trusted_proxies is not configured.
        """
        if ip_addr is None:
            raise InvalidAuthError("Unknown remote address")

        if not self.hass.http.trusted_proxies:
            _LOGGER.warning("trusted_proxies is not configured")
            raise InvalidAuthError("trusted_proxies is not configured")

        if not any(ip_addr in trusted_network for trusted_network in self.hass.http.trusted_proxies):
            _LOGGER.warning("Remote IP not in trusted proxies: %s", ip_addr)
            raise InvalidAuthError("Not in trusted_proxies")


class HeaderLoginFlow(LoginFlow):
    """Handler for the login flow."""

    def __init__(
        self,
        auth_provider: CfAccessAuthProvider,
        identity: Optional[Identity],
        ip_address: Optional[IPAddress],
    ) -> None:
        """Initialize the login flow."""
        super().__init__(auth_provider)
        self._identity = identity
        self._ip_address = ip_address

    async def async_step_init(self, user_input=None) -> Dict[str, Any]:
        """Handle the step of the form."""
        provider = cast(CfAccessAuthProvider, self._auth_provider)

        try:
            _LOGGER.debug("Validating access for IP: %s", self._ip_address)
            provider.async_validate_access(self._ip_address)
        except InvalidAuthError as exc:
            _LOGGER.debug("Invalid auth: %s", exc)
            return self.async_abort(reason="not_allowed")

        identity = self._identity
        if identity is None:
            return self.async_abort(reason="not_allowed")

        result: Dict[str, str] = {
            CRED_ISSUER: identity.issuer,
            CRED_SUBJECT: identity.subject,
            CRED_EMAIL: identity.email,
        }

        user = await provider.async_find_user(identity)
        if user is not None:
            if not user.is_active:
                _LOGGER.info("User %s is not active", user.name)
                return self.async_abort(reason="not_allowed")
            _LOGGER.debug("Matched existing user %s, finishing login flow", user.name)
            result[RESULT_USER] = user.id
            return await self.async_finish(result)

        if not await provider.async_may_provision(identity):
            _LOGGER.debug("No matching user found")
            return self.async_abort(reason="not_allowed")

        _LOGGER.debug("No matching user found, will provision %s", identity.email)
        result[RESULT_NAME] = await provider.async_resolve_display_name(identity)
        return await self.async_finish(result)
