# Cloudflare Access Auth Provider for Home Assistant

This custom component lets Home Assistant sign users in with the identity that [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/) has already verified. Cloudflare Access (with any identity provider, e.g. Microsoft Entra ID) does the login, and Home Assistant takes the user from the signed `Cf-Access-Jwt-Assertion` JWT, with no second login screen. Optionally, missing users are created on their first login ([just-in-time provisioning](#just-in-time-provisioning)).

## Prerequisites

1. Home Assistant 2026.2 or newer (tested with 2026.2 and 2026.10) and [HACS](https://hacs.xyz/).
2. A Cloudflare Access application in front of Home Assistant, typically via a `cloudflared` tunnel.
3. Every request to Home Assistant from outside must go through Cloudflare Access. The JWT is only trusted if the TCP connection comes from an address in `http.trusted_proxies`.

## Installation

Add this repository to [HACS](https://hacs.xyz/) as a custom repository (type *Integration*), install it and update your `configuration.yaml`:

```yaml
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 172.30.33.0/24 # The address cloudflared connects from, e.g. the HAOS add-on network

cfaccess:
  issuer: https://<yourteam>.cloudflareaccess.com
  audience: <Application Audience (AUD) tag of the Access application>
  # jwt_header: Cf-Access-Jwt-Assertion  # default

  # Optional, see below
  # link_existing_users: false
  # provisioning:
  #   enabled: true
```

Restart Home Assistant and open it through your Cloudflare Access domain.

To debug, raise the log level. Tokens, cookies and headers are never logged.

```yaml
logger:
  logs:
    custom_components.cfaccess: debug
```

## Just-in-time provisioning

Users that don't exist yet can be created on their first successful login. Users that already exist are simply logged in.

```yaml
cfaccess:
  issuer: https://<yourteam>.cloudflareaccess.com
  audience: <AUD tag>

  provisioning:
    enabled: true                    # default: false
    automatic_user_creation: true    # default: true, create missing users
    automatic_person_creation: true  # default: true, create a linked person
    allowed_email_domains:           # default: [] = everyone Cloudflare Access lets through
      - example.com
    default_admin: false             # default: false, new users join the "Users" group
```

| Topic | Behaviour |
| --- | --- |
| User creation | On the first successful login, if no matching user exists and the email domain is allowed |
| Person creation | A person linked to the new user (needs the `person` integration, part of `default_config`) |
| Password | None. Provisioned users only have Cloudflare Access credentials and can't log in with username/password, e.g. on the local network |
| User identification | The JWT issuer plus the Cloudflare subject (`sub`), stored in the user's credentials. A changed email address does not create a new user, and the stored email is updated |
| Admin rights | No, unless `default_admin: true` |
| Display name | From the token claims (`name`, `given_name`/`family_name`, also inside `custom`), else from Cloudflare's `get-identity` endpoint, else derived from the email (`max.mustermann@…` → `Max Mustermann`) |
| Before onboarding | Nothing is created while Home Assistant has no users yet, because the first user would become the owner |
| Deactivated users | Rejected, not recreated |

Signature, issuer, audience and lifetime (`exp`, `nbf`) of the JWT are validated before any user is looked up or created. `allowed_email_domains` only limits the creation of new users. Who may log in at all is decided by your Cloudflare Access policy.

## Existing users

Users are matched by issuer and subject only. An existing Home Assistant account is **never** taken over just because its username or name matches the email address in the JWT.

To bind existing accounts (e.g. ones created before this integration, or by a previous version of it), enable `link_existing_users: true`. Then, on login, a user that is not yet bound to a Cloudflare identity and whose Home Assistant **username** (set by an admin, not the display name) equals the email is bound to the Cloudflare subject. From then on only that subject can use the account. You can turn the option off again once everyone has logged in.

If provisioning is enabled, `link_existing_users` is off and a user with that username exists, the login is rejected instead of creating a duplicate account.

## How it works

- The provider is added in front of Home Assistant's other auth providers. It does **not** replace any Home Assistant route. The native `/auth/login_flow` and `/auth/token` views stay in charge, including their request validation and PKCE (`code_challenge` / `code_challenge_method=S256`, bound to the authorization code and checked against the `code_verifier`).
- To read the JWT, the provider uses the HTTP request that Home Assistant itself stores in its `current_request` context variable. The trust check uses the TCP peer address (the proxy), not `X-Forwarded-For`.
- If there is no valid JWT (e.g. on the local network), the provider aborts and the username/password login remains available as a fallback.
- `store-token.js` keeps the tokens in local storage, so a browser refresh does not start a new login. It also calls `/api/cfaccess/identity`, which returns only a hash of issuer and subject. If the Cloudflare user in the browser changed, the stored Home Assistant session is dropped and a fresh login starts.

### Companion app

The Companion app uses the same login flow (with PKCE) in a web view. As long as its requests reach Home Assistant through Cloudflare Access with the JWT header (e.g. via the Cloudflare One / WARP client), it is signed in the same way. This has not been tested yet.

## Development

```bash
pip install -r requirements_test.txt
pytest
```

The tests run complete logins with real signed JWTs through Home Assistant's own login and token endpoints, including PKCE.

## Help! Everything is broken!

Remove the `cfaccess` block from `configuration.yaml` and restart Home Assistant. Username/password login works as before.

## Credits

Forked from https://github.com/junosuarez/hacs_cf_access_auth_provider, which was based on https://github.com/BeryJu/hass-auth-header. Thank you!
