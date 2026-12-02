use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::config::Env;
use laravel::http::client;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_sso_client::{
    Claims, SsoClientServiceProvider, SyncsSsoUsers, decode_jwt, email_trusted,
};
use ring::rand::SystemRandom;
use ring::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::{Value, json};

const KEY: &[u8] = include_bytes!("fixtures/test-key.der");
const SECRET: &str = "client-secret";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub sso_id: String,
    pub email: String,
    #[serde(skip)]
    pub password: Option<laravel::hash::PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

/// Find the user by `sub`, or create them.
#[derive(Clone)]
struct Sync;

impl SyncsSsoUsers<User> for Sync {
    async fn synchronize(&self, claims: &Claims) -> laravel::Result<User> {
        let sub = claims["sub"].as_str().unwrap_or_default().to_owned();
        if !email_trusted(claims) {
            return Err(laravel::abort(403));
        }
        if let Some(user) = User::query()
            .filter(User::sso_id.eq(sub.clone()))
            .first()
            .await?
        {
            return Ok(user);
        }
        create!(User {
            sso_id: sub,
            email: claims["email"].as_str().unwrap_or_default()
        })
        .await
    }
}

async fn home(user: laravel::auth::Authenticated<User>) -> String {
    format!("Hello {}", user.email)
}

fn app(verification: &str) -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_URL", "http://localhost"),
            ("SESSION_DRIVER", "memory"),
            ("CACHE_STORE", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("SSO_SERVER_URL", "https://sso.test"),
            ("SSO_CLIENT_ID", "app-1"),
            ("SSO_CLIENT_SECRET", SECRET),
            ("SSO_VERIFICATION", verification),
        ]))
        .with_providers(|providers| {
            providers.add(SsoClientServiceProvider::<User, Sync>::new(Sync));
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/dashboard", home)
                    .middleware(laravel_rust_sso_client::ensure_sso_authenticated);
            });
        })
        .refresh_database()
        .create()
}

async fn users_table(app: &Application) {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("sso_id");
                table.string("email");
                table.string("password").nullable();
                table.remember_token();
            })
            .await
    })
    .await
    .unwrap();
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key_pair() -> RsaKeyPair {
    RsaKeyPair::from_der(KEY).unwrap()
}

fn jwks() -> Value {
    let pair = key_pair();
    let public = pair.public_key();
    let components: ring::rsa::PublicKeyComponents<Vec<u8>> = public.into();
    json!({ "keys": [{
        "kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
        "n": URL_SAFE_NO_PAD.encode(&components.n),
        "e": URL_SAFE_NO_PAD.encode(&components.e),
    }]})
}

fn jwt(header: &Value, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let pair = key_pair();
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn claims(jti: &str) -> Value {
    json!({
        "iss": "https://sso.test", "aud": ["app-1"], "sub": "u-42", "jti": jti,
        "email": "taylor@laravel.com", "exp": now() + 300, "iat": now(),
    })
}

fn sign(timestamp: &str, payload: &str) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{timestamp}.{payload}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[test]
fn jwts_are_verified_against_the_key_set() {
    let keys = jwks()["keys"].as_array().unwrap().clone();
    let header = json!({ "alg": "RS256", "kid": "k1" });
    let token = jwt(&header, &claims("a"));
    assert_eq!(decode_jwt(&token, &keys, 30).unwrap()["sub"], "u-42");

    let mut parts: Vec<&str> = token.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(json!({ "sub": "admin" }).to_string());
    parts[1] = &forged;
    assert!(
        decode_jwt(&parts.join("."), &keys, 30).is_err(),
        "changed claims"
    );

    let expired = jwt(&header, &json!({ "sub": "u", "exp": now() - 100 }));
    assert!(decode_jwt(&expired, &keys, 30).is_err());
    assert!(decode_jwt(&expired, &keys, 200).is_ok(), "within leeway");

    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode("{}")
    );
    assert!(decode_jwt(&none, &keys, 30).is_err());
    assert!(
        decode_jwt(
            &jwt(&json!({ "alg": "RS256", "kid": "other" }), &claims("b")),
            &keys,
            30
        )
        .is_err()
    );
}

#[tokio::test]
async fn a_login_round_trip_with_jwks_verification() {
    let app = app("jwks");
    users_table(&app).await;
    let token = jwt(&json!({ "alg": "RS256", "kid": "k1" }), &claims("jti-1"));
    let http = app
        .scope(async || {
            client::fake()
                .with(
                    "sso.test/sso/token",
                    json!({ "access_token": token, "token_type": "Bearer" }),
                )
                .with("sso.test/.well-known/jwks.json", jwks())
        })
        .await;

    // A guest is sent to the SSO login, which redirects to the server with PKCE.
    let guest = app.get("/dashboard").await;
    guest.assert_redirect_to("http://localhost/sso/redirect");
    let start = app.get("/sso/redirect").with_cookies_from(&guest).await;
    let location = start.header("location").unwrap().to_owned();
    assert!(
        location.starts_with("https://sso.test/sso/authorize?response_type=code&client_id=app-1"),
        "{location}"
    );
    assert!(location.contains("code_challenge_method=S256"));
    let state: String = location
        .split('&')
        .find_map(|pair| pair.strip_prefix("state="))
        .unwrap()
        .to_owned();

    // The server sends the browser back with a code.
    let back = app
        .get(format!("/sso/callback?code=abc&state={state}"))
        .with_cookies_from(&start)
        .await;
    back.assert_redirect_to("http://localhost/dashboard");
    let sent = http.sent();
    let exchange = sent
        .iter()
        .find(|r| r.url().contains("/sso/token"))
        .unwrap();
    assert!(String::from_utf8_lossy(exchange.body()).contains("code_verifier="));

    app.get("/dashboard")
        .with_cookies_from(&back)
        .await
        .assert_ok()
        .assert_see("Hello taylor@laravel.com");

    // The same token (same jti) can't log in twice.
    let again = app.get("/sso/redirect").await;
    let state = again
        .header("location")
        .unwrap()
        .split('&')
        .find_map(|pair| pair.strip_prefix("state="))
        .unwrap()
        .to_owned();
    app.get(format!("/sso/callback?code=abc&state={state}"))
        .with_cookies_from(&again)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn a_wrong_state_is_refused() {
    let app = app("jwks");
    app.get("/sso/callback?code=abc&state=forged")
        .with_session(json!({ "sso_client": { "state": "expected", "verifier": "v" } }))
        .await
        .assert_status(401);
}

#[tokio::test]
async fn userinfo_verification_checks_the_server_signature() {
    let app = app("userinfo");
    users_table(&app).await;
    let body = json!({ "sub": "u-7", "email": "abigail@laravel.com" }).to_string();
    let timestamp = now().to_string();
    let _http = app
        .scope(async || {
            client::fake()
                .with("sso.test/sso/token", json!({ "access_token": "opaque" }))
                .with(
                    "sso.test/sso/userinfo",
                    client::response()
                        .header("x-sso-timestamp", &timestamp)
                        .header("x-sso-signature", &sign(&timestamp, &body))
                        .body(body.clone()),
                )
        })
        .await;

    let response = app
        .get("/sso/callback?code=abc&state=s1")
        .with_session(json!({ "sso_client": { "state": "s1", "verifier": "v" } }))
        .await;
    response.assert_redirect_to("/");
    app.get("/dashboard")
        .with_cookies_from(&response)
        .await
        .assert_see("Hello abigail@laravel.com");
}

#[tokio::test]
async fn the_logout_webhook_revokes_sessions_of_the_subject() {
    let app = app("userinfo");
    users_table(&app).await;
    let body = json!({ "sub": "u-7", "email": "abigail@laravel.com" }).to_string();
    let timestamp = now().to_string();
    let _http = app
        .scope(async || {
            client::fake()
                .with("sso.test/sso/token", json!({ "access_token": "opaque" }))
                .with(
                    "sso.test/sso/userinfo",
                    client::response()
                        .header("x-sso-timestamp", &timestamp)
                        .header("x-sso-signature", &sign(&timestamp, &body))
                        .body(body.clone()),
                )
        })
        .await;
    let login = app
        .get("/sso/callback?code=abc&state=s1")
        .with_session(json!({ "sso_client": { "state": "s1", "verifier": "v" } }))
        .await;

    let payload =
        json!({ "event": "logout", "aud": "app-1", "sub": "u-7", "jti": "w1" }).to_string();
    app.post("/sso/slo-webhook")
        .header("content-type", "application/json")
        .header("x-sso-timestamp", &timestamp)
        .header("x-sso-signature", "00")
        .body(payload.clone())
        .await
        .assert_status(401);
    app.post("/sso/slo-webhook")
        .header("content-type", "application/json")
        .header("x-sso-timestamp", &timestamp)
        .header("x-sso-signature", sign(&timestamp, &payload))
        .body(payload)
        .await
        .assert_status(204);

    app.get("/dashboard")
        .with_cookies_from(&login)
        .await
        .assert_redirect_to("http://localhost/sso/redirect");
}
