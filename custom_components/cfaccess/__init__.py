"""Cloudflare Access authentication provider for Home Assistant.

The provider is injected in front of the other auth providers. It reads the signed Cloudflare
Access JWT from the HTTP request of the native login flow (via Home Assistant's
`current_request` context variable), so Home Assistant's own `/auth/login_flow` view - including
its request validation and PKCE handling - stays untouched.
"""
from __future__ import annotations

import hashlib
import logging
import os.path
from collections import OrderedDict

import homeassistant.helpers.config_validation as cv
import voluptuous as vol
from aiohttp.web import Request, Response
from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import HomeAssistantView, StaticPathConfig
from homeassistant.core import HomeAssistant
from homeassistant.helpers.typing import ConfigType

from . import CfAccessAuthProvider

DOMAIN = "cfaccess"
_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = vol.Schema(
    {
        DOMAIN: vol.Schema(
            {
                vol.Optional("jwt_header", default="Cf-Access-Jwt-Assertion"): cv.string,
                vol.Required("audience"): cv.string,
                vol.Required("issuer"): cv.url,
                # Kept for backwards compatibility. Headers / tokens are never logged.
                vol.Optional("debug", default=False): cv.boolean,
                vol.Optional("link_existing_users", default=False): cv.boolean,
                vol.Optional("provisioning", default={}): vol.Schema(
                    {
                        vol.Optional("enabled", default=False): cv.boolean,
                        vol.Optional("automatic_user_creation", default=True): cv.boolean,
                        vol.Optional("automatic_person_creation", default=True): cv.boolean,
                        vol.Optional("allowed_email_domains", default=[]): vol.All(
                            cv.ensure_list, [cv.string]
                        ),
                        vol.Optional("default_admin", default=False): cv.boolean,
                    }
                ),
            }
        )
    },
    extra=vol.ALLOW_EXTRA,
)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Inject the CfAccess auth provider."""
    conf = config[DOMAIN]

    # Load script to store tokens in local storage, else we'll re-auth on every browser refresh.
    await hass.http.async_register_static_paths(
        [
            StaticPathConfig(
                "/cfaccess/store-token.js",
                os.path.join(os.path.dirname(__file__), "store-token.js"),
                cache_headers=False,
            )
        ]
    )
    add_extra_js_url(hass, "/cfaccess/store-token.js")

    # There is no public API to add an auth provider at runtime. Put ours first, so it is
    # tried first; the other providers (e.g. username/password) stay available as fallback.
    provider = CfAccessAuthProvider.CfAccessAuthProvider(hass, hass.auth._store, conf)
    providers = OrderedDict()
    providers[(provider.type, provider.id)] = provider
    providers.update(hass.auth._providers)
    hass.auth._providers = providers
    _LOGGER.debug("Injected CfAccess auth provider")

    # Lets the frontend detect a change of the Cloudflare user, see store-token.js
    hass.http.register_view(CfAccessIdentityView(provider))
    return True


class CfAccessIdentityView(HomeAssistantView):
    """Return an opaque id of the Cloudflare identity of the current request.

    Used by the frontend to drop stored HASS tokens when a different Cloudflare user
    is logged in in the same browser. Only a hash is returned, no personal data.
    """

    url = "/api/cfaccess/identity"
    name = "api:cfaccess:identity"
    requires_auth = False

    def __init__(self, provider: CfAccessAuthProvider.CfAccessAuthProvider) -> None:
        self._provider = provider

    async def get(self, request: Request) -> Response:
        identity = await self._provider.async_identity_from_request(request)
        if identity is None:
            return self.json({"id": None})
        digest = hashlib.sha256(f"{identity.issuer}\n{identity.subject}".encode()).hexdigest()
        return self.json({"id": digest})
