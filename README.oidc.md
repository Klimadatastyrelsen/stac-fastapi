# OIDC authentication

Install the optional dependency:

```bash
pip install "stac-fastapi.api[oidc]"
```

Enable authentication after registering the API routes:

```python
from stac_fastapi.api.oidc import OIDCTokenAuth

OIDCTokenAuth(
    issuer="https://issuer.example",
    audience="stac",
    jwks_url="https://issuer.example/jwks",
    algorithms=("EdDSA",),
    introspection_url="https://issuer.example/api/keys/introspect",
    introspection_client_id="stac-api",
    introspection_client_secret="...",
    introspection_webservice="rest/stac",
).install(api.app)
```

One credential reaches the API as an `Authorization: Bearer` header, a `token`
header or a `token` query parameter, in that order of preference. The query
parameter carries the API keys that desktop clients use, which cannot run an
OAuth flow.

A token with three dot-separated segments is treated as a JWT and verified in
process against the cached JWKS. Validation defaults to EdDSA, with 60 seconds
of clock leeway and a 3-second JWKS timeout. Pass accepted JWT algorithms
through `algorithms`. Tokens must contain `exp`, `iat`, `iss`, `aud` and `sub`.

Anything else is an opaque API key, which carries nothing to verify, so it is
resolved at the issuer over RFC 7662. The call is a form POST authenticated as
this API's own OAuth client with HTTP Basic. A key is accepted when the reply
is `active`, names this issuer in `iss`, holds `api:access` in `scope`, has not
expired and carries a subject. It must also either name the introspection
client id in `aud`, or list a path in `webservices` that reaches
`introspection_webservice`, this API's path at the gateway. A path reaches
itself and everything below it, the same rule as the kds-auth gateway adaptor.
Legacy keys, which kds-auth copied from the old brugerstyring, carry only
paths, so they need the second rule. Without `introspection_webservice`, only
`aud` counts. Decisions, allow and deny alike, are cached for 30 seconds and
never past the key's `exp`, so a revoked key keeps working for up to 30
seconds. Transport failures are not cached and answer 503. Without
`introspection_url` the opaque path is closed and only JWTs are accepted.

The dependency makes the claims, or the introspection reply, available through
`request.state.auth`, and puts the `entitlements` claim in
`request.scope["allowed_products"]`. A row's product id must equal an entitlement key
to be reached; a claim that is not a list of strings is rejected. Public data
carries no product at all, so an absent or empty claim still reaches it. An API
key carries the claim only from kds-auth 4.1.0, and only an organisation key
can hold an entitlement.
