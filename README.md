![Laravel Rust SSO Client](banners/laravel-rust-sso-client.png)

# Laravel Rust SSO Client

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-sso-client?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-sso-client/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-sso-client/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-sso-client/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-sso-client?style=flat-square)](LICENSE.md)

SSO client for [Laravel for Rust](https://laravel.com/rust). It logs users in against an SSO server with the OAuth2 authorization code flow and PKCE, then verifies the access token in one of two ways:

- **JWKS** (default): checks the RS256 signature locally against the server's JWKS.
- **Userinfo**: calls the server's userinfo endpoint and checks its HMAC signature.

It also handles single logout through a signed webhook.

Rust port of [jeffersongoncalves/laravel-sso-client](https://github.com/jeffersongoncalves/laravel-sso-client), the counterpart of [laravel-sso-server](https://github.com/jeffersongoncalves/laravel-sso-server).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-sso-client = { git = "https://github.com/jeffersongoncalves/laravel-rust-sso-client" }
```

Your app turns verified claims into its own user. Implement `SyncsSsoUsers` for that, then register the provider with your user type:

```rust
use laravel_rust_sso_client::{Claims, SsoClientServiceProvider, SyncsSsoUsers, email_trusted};

#[derive(Clone)]
struct SyncUsers;

impl SyncsSsoUsers<User> for SyncUsers {
    async fn synchronize(&self, claims: &Claims) -> laravel::Result<User> {
        let sub = claims["sub"].as_str().unwrap_or_default().to_owned();
        if let Some(user) = User::query().filter(User::sso_id.eq(sub.clone())).first().await? {
            return Ok(user);
        }
        // Link an existing local account by email only when the server verified it:
        // if !email_trusted(claims) { return Err(laravel::abort(403)); }
        create!(User { sso_id: sub, email: claims["email"].as_str().unwrap_or_default() }).await
    }
}

Application::configure()
    .with_providers(|providers| {
        providers.add(SsoClientServiceProvider::<User, SyncUsers>::new(SyncUsers));
    })
```

The provider registers these routes (rename the prefix with `SSO_ROUTE_PREFIX`):

| Route | Group | |
|---|---|---|
| `GET /sso/redirect` | web | Stores `state` and the PKCE verifier in the session, then redirects to the server |
| `GET /sso/callback` | web | Checks `state`, exchanges the code, verifies the claims, syncs and logs in the user, then redirects to the intended URL or `/` |
| `POST /sso/logout` | web | Logs out locally, then at the server (token hint) |
| `POST /sso/slo-webhook` | none | Server-to-server single logout, authenticated by HMAC |

Protect pages with the middleware:

```rust
route.get("/dashboard", dashboard).middleware(laravel_rust_sso_client::ensure_sso_authenticated);
```

The middleware handles three cases:

- **Guest**: redirected to `/sso/redirect`, with the page remembered as the intended URL. A JSON request gets a `401` instead.
- **Session revoked by single logout**: the session is invalidated.
- **Logged in**: the request passes through.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SSO_SERVER_URL` | — | SSO server base URL |
| `SSO_ISSUER` | server URL | Expected `iss` |
| `SSO_CLIENT_ID` | — | Expected in `aud` |
| `SSO_CLIENT_SECRET` | — | Token exchange, and the HMAC key for signed responses and the webhook |
| `SSO_REDIRECT_URI` | `<APP_URL>/sso/callback` | |
| `SSO_POST_LOGOUT_REDIRECT_URI` | home | |
| `SSO_VERIFICATION` | `jwks` | `jwks` or `userinfo` |
| `SSO_ROUTE_PREFIX` | `sso` | |

Endpoint paths, JWKS cache TTL (300 s), leeway (30 s), signature tolerance (300 s), HTTP timeout and home are fields on `SsoClientConfig`.

## Security notes

- **`state` and verifier**: single-use, and compared in constant time.
- **JWKS mode**: only `RS256` is accepted. The token must carry `sub`, `jti` and `exp`, `iss` must match, and `aud` must contain the client id. An unknown `kid` refetches the key set once.
- **Token replay**: each `jti` is accepted once, recorded in the cache until the token expires.
- **Signatures** (userinfo responses and the webhook): `X-SSO-Signature` is the hex HMAC-SHA256 of `timestamp.body`, keyed with the client secret. `X-SSO-Timestamp` must fall within the tolerance.
- **Webhook replay**: each `jti` is processed once. It revokes every session of that `sub` that logged in before the call.
- **Shared cache**: replay and logout state live in the cache. Use a shared store (database or Redis) when you run more than one process.

## Testing

```bash
cargo test
```

The tests use `refresh_database` with SQLite, which fails on Windows (sqlx can't rebuild drive-letter paths as URLs). Run them in CI or in Linux/WSL. `tests/fixtures/test-key.der` is an RSA key made only for the tests.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
