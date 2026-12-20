// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bill8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Auth token verification for Bill8:Payments (steps 1-4). Step 5 -
//! the Shield gate - is the authorization decision.

use axum::http::{self, HeaderMap, StatusCode};

use crate::config::PaymentsConfig;

pub use sentin8::auth::client::AuthContext;

/// The header a service caller uses to name the tenant it is acting for.
///
/// The platform tenancy contract: `x-sentin8-env-id` is replaced by the TLS
/// context middleware from the Host mapping (the platform-plane host maps to
/// the SYSTEM env), so a caller on a tenant's behalf must name the tenant
/// explicitly on this header - the same one func, storage, cron and the CLI
/// lane read.
pub const TARGET_ENV_HEADER: &str = "x-sentin8-target-env-id";

/// Verify the Bearer token and return the auth context.
///
/// # Errors
/// Returns `401` with a reason when the bearer token is missing, expired,
/// or fails signature/issuer verification.
pub async fn verify_token(
    config: &PaymentsConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.sentin8_auth_client, headers).await
}

/// Bearer-first, certificate fallback (the Bank8:Ledger precedent).
///
/// A Bearer JWT always wins. The client-certificate workload identity is
/// resolved ONLY when no Authorization header is present: the hotel services
/// create a charge with their `pms-payments` / `upsell-payments` /
/// `pos-payments` workload certificate and no token at all (the TLS handshake
/// IS the identity), so a bearer-only check answered 401 on every charge.
pub async fn verify(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &PaymentsConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    let has_bearer =
        headers.contains_key(http::header::AUTHORIZATION) || headers.contains_key("authorization");
    if !has_bearer {
        if let Some(workload) =
            sentin8::auth::client::resolve_workload_identity(registry, headers).await?
        {
            let tls = sentin8::middleware::context::TLSContext::from_headers(headers);
            return Ok(AuthContext::from_workload(workload, tls.env_id));
        }
    }
    verify_token(config, headers).await
}

/// Resolve the tenant env a request operates on, honouring an explicit
/// target env on the platform tenancy contract ([`TARGET_ENV_HEADER`]).
///
/// - No target named → the caller's own env (the token claims, or the TLS
///   env on the certificate path). This is the existing path, unchanged.
/// - Target equal to the caller's env → the same thing.
/// - Target different → only a **certificate-authenticated workload**
///   (`a.workload` is the authorization record: the caller is not a person
///   and may act for any tenant it serves) or an admin scope may cross. A
///   user token naming another env is refused: cross-env access must come
///   from a role, never a request field.
/// - Malformed → 400, never a silent fallback to the caller's env.
///
/// The tenant is DATA on the request, never derived from a hostname
/// (AGENTS.md: "Services read these headers - never do their own
/// hostname-based tenant resolution").
pub fn resolve_request_env(
    a: &AuthContext,
    headers: &HeaderMap,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    let requested = headers
        .get(TARGET_ENV_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(raw) = requested else {
        return Ok(a.env_id());
    };
    let env = uuid::Uuid::parse_str(raw).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid target_env_id: {e}"),
        )
    })?;
    if env == a.env_id() {
        return Ok(env);
    }
    let authorized = a.workload.is_some()
        || a.is_platform_admin()
        || a.claims.is_org_admin()
        || a.claims.is_env_admin();
    if !authorized {
        return Err((
            StatusCode::FORBIDDEN,
            "caller has no role in the target environment".into(),
        ));
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentin8::auth::client::VerifiedClaims;

    fn auth_env(own: uuid::Uuid, workload: bool) -> AuthContext {
        AuthContext {
            claims: VerifiedClaims {
                sub: "subject".into(),
                iss: "https://auth.invalid".into(),
                aud: "bill8-payments".into(),
                jti: "j".into(),
                iat: 0,
                exp: i64::MAX,
                token_tp: if workload {
                    "m2m".into()
                } else {
                    "access".into()
                },
                scope: String::new(),
                env_id: Some(own.to_string()),
                email: None,
                act: None,
                vertical: None,
                service_type: None,
            },
            workload: workload.then(|| sentin8::auth::client::WorkloadIdentity {
                workload: "pms-payments".to_string(),
                scopes: Vec::new(),
                vertical: None,
                service_type: None,
                thumbprint: "t".to_string(),
            }),
        }
    }

    fn target_headers(target: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(t) = target {
            headers.insert(TARGET_ENV_HEADER, t.parse().expect("a header value"));
        }
        headers
    }

    #[test]
    fn no_target_resolves_the_callers_own_env() {
        let own = uuid::Uuid::new_v4();
        assert_eq!(
            resolve_request_env(&auth_env(own, false), &target_headers(None)).unwrap(),
            own
        );
    }

    #[test]
    fn a_certificate_workload_may_name_another_tenant() {
        let own = uuid::Uuid::new_v4();
        let target = uuid::Uuid::new_v4();
        let env = resolve_request_env(
            &auth_env(own, true),
            &target_headers(Some(&target.to_string())),
        )
        .expect("a workload may cross");
        assert_eq!(env, target);
    }

    #[test]
    fn a_user_token_may_not_name_another_tenant() {
        let own = uuid::Uuid::new_v4();
        let target = uuid::Uuid::new_v4();
        let refusal = resolve_request_env(
            &auth_env(own, false),
            &target_headers(Some(&target.to_string())),
        )
        .unwrap_err();
        assert_eq!(refusal.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_malformed_target_is_a_400_not_a_silent_fallback() {
        let own = uuid::Uuid::new_v4();
        let refusal =
            resolve_request_env(&auth_env(own, true), &target_headers(Some("production")))
                .unwrap_err();
        assert_eq!(refusal.0, StatusCode::BAD_REQUEST);
        assert!(refusal.1.contains("invalid target_env_id"), "{}", refusal.1);
    }
}
