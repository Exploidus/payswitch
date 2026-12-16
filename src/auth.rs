use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

use crate::adapters::instant_mfs::{hmac_sha256_hex, verify_hmac_sha256_hex};
use crate::error::PaySwitchError;

const MAX_REPLAY_CACHE_ENTRIES: usize = 50_000;
const MAX_RATE_BUCKETS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiRole {
    Admin,
    Operator,
    Auditor,
}

impl ApiRole {
    pub fn allows(&self, required: ApiRole) -> bool {
        matches!(
            (self, required),
            (ApiRole::Admin, _)
                | (ApiRole::Operator, ApiRole::Operator | ApiRole::Auditor)
                | (ApiRole::Auditor, ApiRole::Auditor)
        )
    }
}

/// Replay protection store. An entry must live exactly as long as its signature could still pass
/// the timestamp check, i.e. until `timestamp + max_clock_skew`. That moment is NOT the insertion
/// time: a request dated `now + skew` stays acceptable until `now + 2 * skew`, so entries are
/// indexed by their own expiry (not by arrival order) and purged in expiry order.
#[derive(Default)]
struct ReplayCache {
    seen: HashMap<(String, String), i64>,
    by_expiry: BTreeMap<i64, Vec<(String, String)>>,
}

impl ReplayCache {
    fn purge(&mut self, now: i64) {
        while let Some(expiry) = self.by_expiry.keys().next().copied() {
            if expiry >= now {
                break;
            }
            if let Some(keys) = self.by_expiry.remove(&expiry) {
                for key in keys {
                    self.seen.remove(&key);
                }
            }
        }
    }

    fn insert(&mut self, key: (String, String), expiry: i64) {
        self.seen.insert(key.clone(), expiry);
        self.by_expiry.entry(expiry).or_default().push(key);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailureKind {
    Unauthorized,
    Forbidden,
}

#[derive(Debug, Clone)]
pub struct ApiCredential {
    pub key_id: String,
    pub secret: Vec<u8>,
    pub role: ApiRole,
}

pub struct AuthRegistry {
    credentials: RwLock<HashMap<String, ApiCredential>>,
    seen_signatures: Mutex<ReplayCache>,
    max_clock_skew_secs: u64,
}

impl AuthRegistry {
    pub fn new(max_clock_skew_secs: i64) -> Self {
        Self {
            credentials: RwLock::new(HashMap::new()),
            seen_signatures: Mutex::new(ReplayCache::default()),
            max_clock_skew_secs: max_clock_skew_secs.max(0) as u64,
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
        let mut canonical =
            format!("{}\n{}\n{}\n", timestamp, method.to_uppercase(), path).into_bytes();
        canonical.extend_from_slice(body);
        hmac_sha256_hex(secret, &canonical)
    }

    /// Verifies timestamp, HMAC-SHA256 signature (constant-time), replay cache, and RBAC role.
    ///
    /// Signature verification always precedes the RBAC role check, and unknown `key_id` vs bad
    /// signature return identical errors to prevent key/role enumeration.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_request_classified(
        &self,
        key_id: &str,
        timestamp: i64,
        method: &str,
        path: &str,
        body: &[u8],
        signature_hex: &str,
        required_role: ApiRole,
    ) -> Result<ApiRole, (AuthFailureKind, PaySwitchError)> {
        let now = Utc::now().timestamp();
        let skew = now.saturating_sub(timestamp).unsigned_abs();
        if skew > self.max_clock_skew_secs {
            return Err((
                AuthFailureKind::Unauthorized,
                PaySwitchError::InvalidRailRequest(
                    "request timestamp outside replay window".into(),
                ),
            ));
        }

        let (secret, role) = {
            let creds = self.credentials.read();
            match creds.get(key_id) {
                Some(c) => (c.secret.clone(), c.role),
                None => {
                    return Err((
                        AuthFailureKind::Unauthorized,
                        PaySwitchError::InvalidRailRequest("authentication failed".into()),
                    ));
                }
            }
        };

        let mut canonical =
            format!("{}\n{}\n{}\n", timestamp, method.to_uppercase(), path).into_bytes();
        canonical.extend_from_slice(body);
        if !verify_hmac_sha256_hex(&secret, &canonical, signature_hex) {
            return Err((
                AuthFailureKind::Unauthorized,
                PaySwitchError::InvalidRailRequest("authentication failed".into()),
            ));
        }

        // Replay protection: reject any signature already seen within the active clock-skew window.
        // The cache is never cleared wholesale (that would reopen the whole replay window); when it
        // is saturated with live entries, new requests are refused instead.
        {
            let mut cache = self.seen_signatures.lock();
            cache.purge(now);
            let cache_key = (key_id.to_string(), signature_hex.to_ascii_lowercase());
            if cache.seen.contains_key(&cache_key) {
                return Err((
                    AuthFailureKind::Unauthorized,
                    PaySwitchError::InvalidRailRequest("replayed request signature".into()),
                ));
            }
            if cache.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
                return Err((
                    AuthFailureKind::Unauthorized,
                    PaySwitchError::InvalidRailRequest(
                        "replay cache saturated; retry shortly".into(),
                    ),
                ));
            }
            let expiry =
                timestamp.saturating_add(self.max_clock_skew_secs.min(i64::MAX as u64) as i64);
            cache.insert(cache_key, expiry);
        }

        if !role.allows(required_role) {
            return Err((
                AuthFailureKind::Forbidden,
                PaySwitchError::InvalidRailRequest("insufficient RBAC role".into()),
            ));
        }

        Ok(role)
    }

    #[allow(clippy::too_many_arguments)]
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
        self.verify_request_classified(
            key_id,
            timestamp,
            method,
            path,
            body,
            signature_hex,
            required_role,
        )
        .map_err(|(_, e)| e)
    }
}

/// Fixed-window per-key rate limiter for API ingress protection with bounded bucket storage.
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
        let window_id = now.div_euclid(self.window_secs);
        let mut map = self.buckets.write();
        if map.len() >= MAX_RATE_BUCKETS {
            map.retain(|_, (w, _)| *w == window_id);
        }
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
