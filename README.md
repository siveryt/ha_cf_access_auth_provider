# CfAccess Auth Provider for Home Assistant

This custom component allows you to delegate authentication to a [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/validating-json/) authenticated reverse proxy.

## Prerequisites

1. You have Home Assistant and [HACS](https://hacs.xyz/) installed.
2. You have Cloudflare Access setup - the free tier is ok, but configuring it is beyond the scope of this readme. There's multiple moving pieces here, but it might look like:
   1. Cloudflare Domain
   2. Cloudflare Zero Trust Application Policy
   3. `cloudflared` tunnel to local reverse proxy
   4. Local Home Assistant instance
3. You're comfortable with reverse proxies and other network config.
4. Either your Home Assistant users have `username` values that exactly match the email addresses Cloudflare Access is authenticating, or you enable [just-in-time provisioning](#just-in-time-provisioning).
5. It's useful for me, maybe it will be useful for you, but it might not work at all. I'm sorry if it causes frustration. Please consider this very experimental.

## Installation

Add this repository to [HACS](https://hacs.xyz/)

Update your configuration.yaml file with

```yaml
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 1.2.3.4/32 # This needs to be set to the IP of your reverse proxy
cfaccess:
  issuer: https://<yourteam>.cloudflareaccess.com
  audience: <audience ID token from Application Overview>
  # Optional if you're using something other than cloudflare but which you believe is cfaccess compatible
  # jwt_header: Cf-Access-Jwt-Assertion
  # Optionally enable debug mode to see the headers Home-Assistant gets
  debug: true
  # Optionally create Home Assistant users on their first login, see below
  # provisioning:
  #   enabled: true
# Optionally, if something is not working right, add this block below to get more information
logger:
  default: info
  logs:
    custom_components.cfaccess: debug
```

Afterwards, restart Home Assistant and try accessing it from your Cloudflare Access domain.

## How it works

This was forked from https://github.com/BeryJu/hass-auth-header, so it might conflict if you try installing both AuthProviders at once.

On boot, two main things are done when the integration is enabled:

1. The default `LoginFlowIndexView` view is replaced. This view is called when you submit the login form. The replacement for this view, `RequestLoginFlowResourceView`, simply adds the HTTP Request to the context. This context is passed to authentication Providers.

   Normally the Request is not included, as none of the providers require it.

2. The CfAccess Authentication Provider is injected into the providers, _before_ the other authentication providers.

   This ensures that Header auth is tried first, and if it fails the user can still use username/password.

On an incoming request:

1. Users authenticate themselves to Cloudflare Access (CFA) using various Identity Providers (e.g. Google Auth, OpenID, GitHub, etc. You can self-host your own if you're a masochist). Cloudflare manages the sessions.
2. CFA adds a header to the incoming request saying what the user's email is. It's a signed JWT, so you can verify that it hasn't been tampered with. If you trust the signature, and trust CFA, then you can trust that this is the user's email address.
3. This CfAccessAuthProvider integration transparently verifies the signature, looks for the corresponding Home Assistant user, and transparently signs them in.

Instead of Home Assistant showing a login page, that's now CFA's job.

## Just-in-time provisioning

Users can be created in Home Assistant on their first successful login through Cloudflare Access. Users that already exist are simply logged in.

```yaml
cfaccess:
  issuer: https://<yourteam>.cloudflareaccess.com
  audience: <audience ID token from Application Overview>
  jwt_header: Cf-Access-Jwt-Assertion
  debug: false

  provisioning:
    enabled: true                    # default: false
    automatic_user_creation: true    # default: true, create missing users
    automatic_person_creation: true  # default: true, create a linked person entity
    allowed_email_domains:           # default: [] = every user Cloudflare lets through
      - example.com
    default_admin: false             # default: false, new users join the "Users" group
```

| Topic | Behaviour |
| --- | --- |
| User creation | On the first successful login, if no matching user exists and the email domain is allowed |
| Person creation | A person linked to the new user (needs the `person` integration, part of `default_config`) |
| Password | None. Provisioned users only have Cloudflare Access credentials, so they can't log in with a username and password, e.g. on the local network |
| User identification | The stable Cloudflare subject id (`sub`) plus the issuer, stored in the user's credentials. A changed email address does not create a new user |
| Admin rights | No, unless `default_admin: true` |
| Display name | From the token claims (`name`, `given_name`/`family_name`, also in `custom`), else from Cloudflare's `get-identity` endpoint, else derived from the email (`max.mustermann@…` → `Max Mustermann`) |
| User switch | The frontend compares the current Cloudflare identity with the one the stored Home Assistant session belongs to. If they differ, the stored session is dropped and a fresh login starts |

Matching an incoming login to an existing user, in order:

1. A user whose Cloudflare Access credentials have the same issuer and subject.
2. Otherwise (only for users that are not yet bound to another Cloudflare identity), a user whose username or name equals the email address. These users get bound to the Cloudflare subject on their next login, so later email changes don't matter.

`allowed_email_domains` only limits the creation of new users; users that already exist can still log in. Who may log in at all is still decided by your Cloudflare Access policy. Deactivated users are not recreated, they are rejected.

## Help! Everything is broken!

If anything goes wrong or Home Assistant fails to load the component correctly, simply remove the `cfaccess` block from your configuration file and restart HASS.

## Forked from

https://github.com/BeryJu/hass-auth-header

Thank you!
