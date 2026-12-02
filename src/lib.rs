//! SSO client for Laravel for Rust: log users in against an SSO server with the OAuth2
//! authorization code flow + PKCE, verify the access token (RS256 against the server's JWKS, or
//! the server's HMAC-signed userinfo), and honor single logout through a signed webhook.
//!
//! Your app maps the verified claims to its own user with [`SyncsSsoUsers`]; the package logs
//! that user in with the session guard.

use std::future::Future;
use std::marker::PhantomData;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::{Auth, Authenticatable};
use laravel::axum::body::to_bytes;
use laravel::axum::http::StatusCode;
use laravel::config::{Config, Env};
use laravel::container::{Inject, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::client::PendingRequest;
use laravel::http::{Next, Redirect, Request, Response, middleware};
use laravel::session::Session;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Verified claims of the logged-in SSO user (`sub`, `email`, `name`...).
pub type Claims = Map<String, Value>;

const SESSION_STATE: &str = "sso_client.state";
const SESSION_VERIFIER: &str = "sso_client.verifier";
const SESSION_SUB: &str = "sso_client.sub";
const SESSION_AUTHENTICATED_AT: &str = "sso_client.authenticated_at";
const SESSION_ACCESS_TOKEN: &str = "sso_client.access_token";
const INTENDED: &str = "url.intended";
pub const TIMESTAMP_HEADER: &str = "x-sso-timestamp";
pub const SIGNATURE_HEADER: &str = "x-sso-signature";

/// How the access token is turned into claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// Verify the RS256 JWT locally against the server's JWKS (cached).
    Jwks,
    /// Ask the server's userinfo endpoint (which rejects logged-out users), HMAC-signed response.
    Userinfo,
}

/// Package config, read from `SSO_*` env vars.
#[derive(Debug, Clone)]
pub struct SsoClientConfig {
    pub server_url: String,
    /// `SSO_ISSUER`, default the server URL.
    pub issuer: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    /// `SSO_REDIRECT_URI`, default `<APP_URL>/<prefix>/callback`.
    pub redirect_uri: Option<String>,
    /// `SSO_POST_LOGOUT_REDIRECT_URI`, default the home URL.
    pub post_logout_redirect_uri: Option<String>,
    pub verification: Verification,
    pub authorize_path: String,
    pub token_path: String,
    pub userinfo_path: String,
    pub jwks_path: String,
    pub logout_path: String,
    pub jwks_cache_ttl: Duration,
    /// Clock skew allowed on `exp`/`nbf`, seconds.
    pub leeway: u64,
    /// Max age of a signed response or webhook, seconds.
    pub signature_tolerance: u64,
    pub http_timeout: Duration,
    /// Where to go after login when there's no intended URL.
    pub home: String,
    /// `SSO_ROUTE_PREFIX`, default `sso`.
    pub prefix: String,
    /// How long a remote logout is remembered (the session lifetime), default 2 hours.
    pub logout_ttl: Duration,
}

impl Default for SsoClientConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            issuer: None,
            client_id: String::new(),
            client_secret: String::new(),
            redirect_uri: None,
            post_logout_redirect_uri: None,
            verification: Verification::Jwks,
            authorize_path: "/sso/authorize".into(),
            token_path: "/sso/token".into(),
            userinfo_path: "/sso/userinfo".into(),
            jwks_path: "/.well-known/jwks.json".into(),
            logout_path: "/sso/logout".into(),
            jwks_cache_ttl: Duration::from_secs(300),
            leeway: 30,
            signature_tolerance: 300,
            http_timeout: Duration::from_secs(5),
            home: "/".into(),
            prefix: "sso".into(),
            logout_ttl: Duration::from_secs(120 * 60),
        }
    }
}

impl SsoClientConfig {
    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.server_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    fn issuer(&self) -> &str {
        self.issuer
            .as_deref()
            .unwrap_or_else(|| self.server_url.trim_end_matches('/'))
    }

    fn secret(&self) -> laravel::Result<&str> {
        if self.client_secret.is_empty() {
            return Err(sso_error("SSO_CLIENT_SECRET is not configured."));
        }
        Ok(&self.client_secret)
    }

    fn redirect_uri(&self) -> String {
        self.redirect_uri.clone().unwrap_or_else(|| {
            laravel::url::to(&format!("/{}/callback", self.prefix.trim_matches('/')))
        })
    }

    fn post_logout_redirect_uri(&self) -> String {
        self.post_logout_redirect_uri
            .clone()
            .unwrap_or_else(|| laravel::url::to(&self.home))
    }
}

fn config() -> SsoClientConfig {
    laravel::config::config()
        .section::<SsoClientConfig>()
        .clone()
}

/// An SSO failure: a `401` for the browser, the reason in the message.
fn sso_error(message: impl Into<String>) -> laravel::Error {
    laravel::abort_with(401, message)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn query(pairs: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(pairs).unwrap_or_default()
}

/// Start a login: store a fresh `state` and PKCE verifier in the session and return the server's
/// authorize URL.
#[must_use]
pub fn authorization_url(session: &Session) -> String {
    let config = config();
    let state = laravel::str::random(40);
    let verifier = laravel::str::random(64);
    session.put(SESSION_STATE, &state);
    session.put(SESSION_VERIFIER, &verifier);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let redirect_uri = config.redirect_uri();
    format!(
        "{}?{}",
        config.endpoint(&config.authorize_path),
        query(&[
            ("response_type", "code"),
            ("client_id", &config.client_id),
            ("redirect_uri", &redirect_uri),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
    )
}

/// The server's logout URL, with the access token as hint.
#[must_use]
pub fn logout_url(access_token: &str) -> String {
    let config = config();
    let back = config.post_logout_redirect_uri();
    format!(
        "{}?{}",
        config.endpoint(&config.logout_path),
        query(&[
            ("client_id", &config.client_id),
            ("token_hint", access_token),
            ("post_logout_redirect_uri", &back),
        ])
    )
}

fn http(config: &SsoClientConfig) -> PendingRequest {
    PendingRequest::new()
        .timeout(config.http_timeout)
        .accept_json()
}

/// Exchange an authorization code (and its PKCE verifier) for an access token.
///
/// # Errors
///
/// `401` when the server refuses the code or can't be reached.
pub async fn request_access_token(code: &str, verifier: &str) -> laravel::Result<String> {
    let config = config();
    let redirect_uri = config.redirect_uri();
    let response = http(&config)
        .post(config.endpoint(&config.token_path))
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", config.client_id.as_str()),
            ("client_secret", config.secret()?),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|error| sso_error(format!("SSO server unreachable: {error}")))?;
    let body: Value = response.json().unwrap_or(Value::Null);
    if response.failed() {
        let detail = body["error"]
            .as_str()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        return Err(sso_error(format!(
            "SSO token exchange failed with HTTP {}{detail}.",
            response.status().as_u16()
        )));
    }
    body["access_token"]
        .as_str()
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| sso_error("SSO token response has no access_token."))
}

/// Exchange a code for verified claims, using the configured verification.
///
/// # Errors
///
/// `401` when any step fails.
pub async fn exchange_code(code: &str, verifier: &str) -> laravel::Result<Claims> {
    let token = request_access_token(code, verifier).await?;
    resolve_claims(&token).await
}

async fn resolve_claims(token: &str) -> laravel::Result<Claims> {
    match config().verification {
        Verification::Jwks => verify_access_token(token).await,
        Verification::Userinfo => fetch_user_info(token).await,
    }
}

/// Check `X-SSO-Signature` (hex HMAC-SHA256 of `timestamp.payload` with the client secret) and
/// that the timestamp is within the tolerance.
///
/// # Errors
///
/// `401` on a bad or stale signature.
pub fn verify_signature(
    payload: &[u8],
    timestamp: Option<&str>,
    signature: Option<&str>,
) -> laravel::Result<()> {
    let config = config();
    let secret = config.secret()?;
    let (Some(timestamp), Some(signature)) = (timestamp, signature) else {
        return Err(sso_error("Invalid X-SSO-Signature."));
    };
    let Ok(at) = timestamp.parse::<u64>() else {
        return Err(sso_error("Invalid X-SSO-Signature."));
    };
    let expected = hex::decode(signature).map_err(|_| sso_error("Invalid X-SSO-Signature."))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| sso_error("Invalid secret."))?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(payload);
    if mac.verify_slice(&expected).is_err() {
        return Err(sso_error("Invalid X-SSO-Signature."));
    }
    if now().abs_diff(at) > config.signature_tolerance {
        return Err(sso_error(
            "X-SSO-Timestamp is outside the tolerance window.",
        ));
    }
    Ok(())
}

/// Resolve claims through the server's userinfo endpoint, which signs its response.
///
/// # Errors
///
/// `401` when the server refuses or the signature is wrong.
pub async fn fetch_user_info(token: &str) -> laravel::Result<Claims> {
    let config = config();
    let response = http(&config)
        .token(token)
        .get(config.endpoint(&config.userinfo_path))
        .send()
        .await
        .map_err(|error| sso_error(format!("SSO server unreachable: {error}")))?;
    if response.failed() {
        return Err(sso_error(format!(
            "SSO userinfo failed with HTTP {}.",
            response.status().as_u16()
        )));
    }
    let body = response.text().into_owned();
    verify_signature(
        body.as_bytes(),
        response.header(TIMESTAMP_HEADER),
        response.header(SIGNATURE_HEADER),
    )?;
    let claims: Claims =
        serde_json::from_str(&body).map_err(|_| sso_error("SSO userinfo is not JSON."))?;
    if claims
        .get("sub")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(sso_error("SSO userinfo response has no \"sub\"."));
    }
    Ok(claims)
}

async fn jwks(refresh: bool) -> laravel::Result<Vec<Value>> {
    const KEY: &str = "sso-client:jwks";
    if !refresh && let Some(Value::Array(keys)) = laravel::cache::get::<Value>(KEY).await? {
        return Ok(keys);
    }
    let config = config();
    let response = http(&config)
        .get(config.endpoint(&config.jwks_path))
        .send()
        .await
        .map_err(|error| sso_error(format!("SSO server unreachable: {error}")))?;
    let body: Value = response.json().unwrap_or(Value::Null);
    let Some(keys) = body["keys"].as_array().filter(|_| !response.failed()) else {
        return Err(sso_error(format!(
            "Unable to fetch SSO JWKS (HTTP {}).",
            response.status().as_u16()
        )));
    };
    laravel::cache::put(KEY, Value::Array(keys.clone()), config.jwks_cache_ttl).await?;
    Ok(keys.clone())
}

fn decode_part(part: &str) -> laravel::Result<Value> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| sso_error("Invalid SSO token: bad base64."))?;
    serde_json::from_slice(&bytes).map_err(|_| sso_error("Invalid SSO token: bad JSON."))
}

/// Verify an RS256 JWT against JWKS keys; returns its claims (time claims checked with leeway).
///
/// # Errors
///
/// `401` when the token is malformed, signed by an unknown key, or expired.
pub fn decode_jwt(token: &str, keys: &[Value], leeway: u64) -> laravel::Result<Claims> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(sso_error("Invalid SSO token: not a JWT."));
    };
    let head = decode_part(header)?;
    if head["alg"] != "RS256" {
        return Err(sso_error("Invalid SSO token: alg must be RS256."));
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| sso_error("Invalid SSO token: bad signature encoding."))?;
    let message = format!("{header}.{payload}");
    let kid = head["kid"].as_str();
    let verified = keys
        .iter()
        .filter(|key| key["kty"] == "RSA" && kid.is_none_or(|kid| key["kid"].as_str() == Some(kid)))
        .any(|key| {
            let (Some(n), Some(e)) = (key["n"].as_str(), key["e"].as_str()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n), URL_SAFE_NO_PAD.decode(e)) else {
                return false;
            };
            ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    message.as_bytes(),
                    &signature,
                )
                .is_ok()
        });
    if !verified {
        return Err(sso_error(
            "Invalid SSO token: signature verification failed.",
        ));
    }
    let Value::Object(claims) = decode_part(payload)? else {
        return Err(sso_error("Invalid SSO token: claims are not an object."));
    };
    let now = now();
    if let Some(exp) = claims.get("exp").and_then(Value::as_u64)
        && now > exp + leeway
    {
        return Err(sso_error("SSO token has expired."));
    }
    for claim in ["nbf", "iat"] {
        if let Some(at) = claims.get(claim).and_then(Value::as_u64)
            && at > now + leeway
        {
            return Err(sso_error(format!(
                "SSO token \"{claim}\" is in the future."
            )));
        }
    }
    Ok(claims)
}

fn kid_of(token: &str) -> Option<String> {
    let header = token.split('.').next()?;
    decode_part(header).ok()?["kid"].as_str().map(str::to_owned)
}

/// Verify an access token locally: RS256 against the JWKS (refetched once for an unknown `kid`),
/// required `sub`/`jti`/`exp`, matching `iss` and `aud`, and single use of `jti`.
///
/// # Errors
///
/// `401` when any check fails.
pub async fn verify_access_token(token: &str) -> laravel::Result<Claims> {
    let config = config();
    let mut keys = jwks(false).await?;
    if let Some(kid) = kid_of(token)
        && !keys
            .iter()
            .any(|key| key["kid"].as_str() == Some(kid.as_str()))
    {
        keys = jwks(true).await?;
    }
    let claims = decode_jwt(token, &keys, config.leeway)?;
    for claim in ["sub", "jti"] {
        if claims
            .get(claim)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(sso_error(format!(
                "SSO token is missing the \"{claim}\" claim."
            )));
        }
    }
    let Some(exp) = claims.get("exp").and_then(Value::as_u64) else {
        return Err(sso_error("SSO token is missing \"exp\"."));
    };
    if claims.get("iss").and_then(Value::as_str) != Some(config.issuer()) {
        return Err(sso_error("SSO token \"iss\" does not match SSO_ISSUER."));
    }
    let audience = match claims.get("aud") {
        Some(Value::String(aud)) => aud == &config.client_id,
        Some(Value::Array(auds)) => auds
            .iter()
            .any(|aud| aud.as_str() == Some(&config.client_id)),
        _ => false,
    };
    if !audience {
        return Err(sso_error(
            "SSO token \"aud\" does not include SSO_CLIENT_ID.",
        ));
    }
    let jti = claims["jti"].as_str().unwrap_or_default();
    let ttl = (exp + config.leeway).saturating_sub(now());
    if !consume_once(jti, ttl).await? {
        return Err(sso_error("SSO token was already used."));
    }
    Ok(claims)
}

/// Remember `id` for `ttl_seconds`; `false` when it was already seen (replay).
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn consume_once(id: &str, ttl_seconds: u64) -> laravel::Result<bool> {
    let key = format!(
        "sso-client:jti:{}",
        hex::encode(Sha256::digest(id.as_bytes()))
    );
    laravel::cache::add(&key, true, Duration::from_secs(ttl_seconds.max(1))).await
}

fn logout_key(sub: &str) -> String {
    format!(
        "sso-client:logout:{}",
        hex::encode(Sha256::digest(sub.as_bytes()))
    )
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Revoke every session of this SSO subject logged in before now.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn logout_subject(sub: &str) -> laravel::Result<()> {
    laravel::cache::put(&logout_key(sub), now_f64(), config().logout_ttl).await
}

/// Whether the session's SSO subject was logged out remotely after this session logged in.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn is_revoked(session: &Session) -> laravel::Result<bool> {
    let Some(sub) = session.get::<String>(SESSION_SUB) else {
        return Ok(false);
    };
    let logged_out_at = laravel::cache::get::<f64>(&logout_key(&sub)).await?;
    let authenticated_at = session.get::<f64>(SESSION_AUTHENTICATED_AT).unwrap_or(0.0);
    Ok(logged_out_at.is_some_and(|at| at >= authenticated_at))
}

/// Maps verified SSO claims to a local user (find, create or update it). Called on every login.
pub trait SyncsSsoUsers<U>: Clone + Send + Sync + 'static {
    /// # Errors
    ///
    /// Any error refuses the login (such as an unverified email that would link an account).
    fn synchronize(&self, claims: &Claims) -> impl Future<Output = laravel::Result<U>> + Send;
}

/// Whether the server vouches for the claims' email (no `email_verified` claim counts as yes).
#[must_use]
pub fn email_trusted(claims: &Claims) -> bool {
    claims
        .get("email_verified")
        .is_none_or(|verified| verified == &Value::Bool(true))
}

/// `GET /<prefix>/redirect`: send the browser to the SSO server.
///
/// # Errors
///
/// Fails without a session (route outside the `web` group).
pub async fn redirect(request: Request) -> laravel::Result<Redirect> {
    Ok(Redirect::to(authorization_url(request.session()?)))
}

/// `GET /<prefix>/callback`: check `state`, exchange the code, verify the claims, sync the user and
/// log them in, then go to the intended URL (or home). Any failure is a `401`.
///
/// # Errors
///
/// `401` when the login can't complete.
pub async fn callback<U: Authenticatable, S: SyncsSsoUsers<U>>(
    auth: Auth<U>,
    sync: Inject<S>,
    request: Request,
) -> laravel::Result<Redirect> {
    let session = request.session()?;
    // Single use, even when validation fails.
    let expected: Option<String> = session.pull(SESSION_STATE);
    let verifier: Option<String> = session.pull(SESSION_VERIFIER);
    let params: Map<String, Value> =
        serde_urlencoded::from_str(request.uri().query().unwrap_or_default()).unwrap_or_default();
    let state = params.get("state").and_then(Value::as_str);
    let same_state = match (expected.as_deref(), state) {
        (Some(expected), Some(state)) => {
            expected.len() == state.len()
                && expected
                    .bytes()
                    .zip(state.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        }
        _ => false,
    };
    if !same_state {
        return Err(sso_error("Invalid SSO state."));
    }
    let (Some(code), Some(verifier)) = (
        params
            .get("code")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty()),
        verifier,
    ) else {
        return Err(sso_error("Missing authorization code."));
    };

    let token = request_access_token(code, &verifier).await?;
    let claims = resolve_claims(&token).await?;
    let user = sync.synchronize(&claims).await?;
    auth.login(&user).await?;

    // Lets a later single-logout webhook (keyed by "sub") revoke this session.
    session.put(SESSION_SUB, claims["sub"].as_str().unwrap_or_default());
    session.put(SESSION_AUTHENTICATED_AT, now_f64());
    // token_hint for client-initiated logout.
    session.put(SESSION_ACCESS_TOKEN, &token);

    let target = session
        .pull::<String>(INTENDED)
        .unwrap_or_else(|| config().home);
    Ok(Redirect::to(target))
}

/// `POST /<prefix>/logout`: log out locally, then at the SSO server when there's a token.
///
/// # Errors
///
/// Fails when the session can't be invalidated.
pub async fn logout<U: Authenticatable>(
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Redirect> {
    let token = request
        .session()?
        .get::<String>(SESSION_ACCESS_TOKEN)
        .filter(|token| !token.is_empty());
    auth.logout().await?;
    Ok(Redirect::to(match token {
        Some(token) => logout_url(&token),
        None => config().post_logout_redirect_uri(),
    }))
}

/// `POST /<prefix>/slo-webhook`: the server's signed single-logout call
/// (`{"event":"logout","aud":client_id,"sub":..,"jti":..}`). Outside the `web` group.
///
/// # Errors
///
/// `401` on a bad signature, `422` on a bad payload.
pub async fn slo_webhook(request: Request) -> laravel::Result<StatusCode> {
    let timestamp = request.header(TIMESTAMP_HEADER).map(str::to_owned);
    let signature = request.header(SIGNATURE_HEADER).map(str::to_owned);
    let body = to_bytes(request.into_http().into_body(), 64 * 1024)
        .await
        .map_err(|_| laravel::abort(413))?;
    verify_signature(&body, timestamp.as_deref(), signature.as_deref())?;

    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let config = config();
    let (Some(sub), Some(jti)) = (
        payload["sub"].as_str().filter(|s| !s.is_empty()),
        payload["jti"].as_str().filter(|s| !s.is_empty()),
    ) else {
        return Err(laravel::abort_with(422, "Invalid SSO logout payload."));
    };
    if payload["event"] != "logout" || payload["aud"].as_str() != Some(config.client_id.as_str()) {
        return Err(laravel::abort_with(422, "Invalid SSO logout payload."));
    }
    if consume_once(&format!("webhook:{jti}"), 2 * config.signature_tolerance).await? {
        logout_subject(sub).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Middleware: only SSO-logged-in users pass. A session revoked by single logout is invalidated;
/// guests go to the SSO login (a `GET` is remembered as the intended URL), JSON requests get `401`.
#[middleware]
pub async fn ensure_sso_authenticated(request: Request, next: Next) -> laravel::Result<Response> {
    let session = request.session()?.clone();
    let mut authenticated = request.authenticated().await?;
    if authenticated && is_revoked(&session).await? {
        session.invalidate()?;
        authenticated = false;
    }
    if authenticated {
        return Ok(next.run(request).await);
    }
    if request.wants_json() {
        return Err(laravel::abort(401));
    }
    if request.method() == laravel::axum::http::Method::GET {
        session.put(INTENDED, request.full_url());
    }
    let prefix = config().prefix;
    let login = Redirect::to(laravel::url::to(&format!(
        "/{}/redirect",
        prefix.trim_matches('/')
    )));
    Ok(laravel::http::IntoResponse::into_response(login))
}

/// Reads `SSO_*`, registers the sync service and the routes: `GET /sso/redirect`,
/// `GET /sso/callback`, `POST /sso/logout` (web group) and `POST /sso/slo-webhook` (no group).
pub struct SsoClientServiceProvider<U, S> {
    sync: S,
    user: PhantomData<fn() -> U>,
}

impl<U, S> SsoClientServiceProvider<U, S> {
    #[must_use]
    pub const fn new(sync: S) -> Self {
        Self {
            sync,
            user: PhantomData,
        }
    }
}

impl<U: Authenticatable, S: SyncsSsoUsers<U>> ServiceProvider for SsoClientServiceProvider<U, S> {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = SsoClientConfig::default();
        config.set(SsoClientConfig {
            server_url: env.get("SSO_SERVER_URL").unwrap_or_default(),
            issuer: env.get::<String>("SSO_ISSUER").filter(|v| !v.is_empty()),
            client_id: env.get("SSO_CLIENT_ID").unwrap_or_default(),
            client_secret: env.get("SSO_CLIENT_SECRET").unwrap_or_default(),
            redirect_uri: env
                .get::<String>("SSO_REDIRECT_URI")
                .filter(|v| !v.is_empty()),
            post_logout_redirect_uri: env
                .get::<String>("SSO_POST_LOGOUT_REDIRECT_URI")
                .filter(|v| !v.is_empty()),
            verification: if env.get::<String>("SSO_VERIFICATION").as_deref() == Some("userinfo") {
                Verification::Userinfo
            } else {
                Verification::Jwks
            },
            prefix: env
                .get("SSO_ROUTE_PREFIX")
                .unwrap_or(defaults.prefix.clone()),
            ..defaults
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.sync.clone());
        let prefix = app
            .config()
            .section::<SsoClientConfig>()
            .prefix
            .trim_matches('/')
            .to_owned();
        let web = prefix.clone();
        app.routing().web(move |route| {
            route.get(&format!("/{web}/redirect"), redirect);
            route.get(&format!("/{web}/callback"), callback::<U, S>);
            route.post(&format!("/{web}/logout"), logout::<U>);
        });
        app.routing().routes(move |route| {
            route.post(&format!("/{prefix}/slo-webhook"), slo_webhook);
        });
    }
}
