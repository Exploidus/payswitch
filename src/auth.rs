use std::collections::HashMap;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::adapters::instant_mfs::{hmac_sha256_hex, verify_hmac_sha256_hex};
use crate::error::PaySwitchError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiRole {
    Admin,
    Operator,
    Auditor,
}

impl ApiRole {
    pub fn allows(&self, required: ApiRole) -> bool {
        match (self, required) {
            (ApiRole::Admin, _) => true,
            (ApiRole::Operator, ApiRole::Operator | ApiRole::Auditor) => true,
            (ApiRole::Auditor, ApiRole::Auditor) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiCredential {
    pub key_id: String,
    pub secret: Vec<u8>,
    pub role: ApiRole,
}

pub struct AuthRegistry {
    credentials: RwLock<HashMap<String, ApiCredential>>,
    max_clock_skew_secs: i64,
}

impl AuthRegistry {
    pub fn new(max_clock_skew_secs: i64) -> Self {
        Self {
            credentials: RwLock::new(HashMap::new()),
            max_clock_skew_secs,
        }
    }

    pub fn register_key(
        &self,
        key_id: impl Into<String>,
        secret: impl Into<Vec<u8>>,
        role: ApiRole,
    ) {
        let key_id = key_id.into();
        self.credentials.write().insert(
            key_id.clone(),
            ApiCredential {
                key_id,
                secret: secret.into(),
                role,
            },
        );
    }

    pub fn sign_payload(
        secret: &[u8],
        timestamp: i64,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> String {
        let mut canonical = format!("{}\n{}\n{}\n", timestamp, method.to_uppercase(), path).into_bytes();
        canonical.extend_from_slice(body);
        hmac_sha256_hex(secret, &canonical)
    }

    pub fn verify_request(
        &self,
        key_id: &str,
        timestamp: i64,
        method: &str,
        path: &str,
        body: &[u8],
        signature_hex: &str,
        required_role: ApiRole,
    ) -> Result<ApiRole, PaySwitchError> {
        let now = Utc::now().timestamp();
        if (now - timestamp).abs() > self.max_clock_skew_secs {
            return Err(PaySwitchError::InvalidRailRequest(
                "request timestamp outside replay window".into(),
            ));
        }
        let creds = self.credentials.read();
        let cred = creds
            .get(key_id)
            .ok_or_else(|| PaySwitchError::InvalidRailRequest("unknown API key_id".into()))?;
        if !cred.role.allows(required_role) {
            return Err(PaySwitchError::InvalidRailRequest(
                "insufficient RBAC role".into(),
            ));
        }
        let mut canonical =
            format!("{}\n{}\n{}\n", timestamp, method.to_uppercase(), path).into_bytes();
        canonical.extend_from_slice(body);
        if !verify_hmac_sha256_hex(&cred.secret, &canonical, signature_hex) {
            return Err(PaySwitchError::InvalidRailRequest(
                "invalid HMAC-SHA256 request signature".into(),
            ));
        }
        Ok(cred.role)
    }
}

/// Fixed-window per-key rate limiter for API ingress protection.
pub struct RateLimiter {
    max_requests: u64,
    window_secs: i64,
    buckets: RwLock<HashMap<String, (i64, u64)>>,
}

impl RateLimiter {
    pub fn new(max_requests: u64, window_secs: i64) -> Self {
        Self {
            max_requests,
            window_secs: window_secs.max(1),
            buckets: RwLock::new(HashMap::new()),
        }
    }

    pub fn check_and_increment(&self, key: &str) -> bool {
        let now = Utc::now().timestamp();
        let window_id = now / self.window_secs;
        let mut map = self.buckets.write();
        let entry = map.entry(key.to_string()).or_insert((window_id, 0));
        if entry.0 != window_id {
            *entry = (window_id, 1);
            true
        } else if entry.1 < self.max_requests {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}
