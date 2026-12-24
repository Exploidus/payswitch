//! East African Mobile Money adapters (Safaricom M-Pesa Daraja & MTN MoMo)
//! and statement parsers for daily reconciliation.

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::adapters::bitcoin::RailAdapter;
use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ledger::Amount;
use crate::metrics::StatementEntry;

/// Normalizes East/West African mobile numbers to E.164 digits without leading `+`
/// (e.g., `+254712345678` -> `254712345678`, `0712345678` with default `254` -> `254712345678`).
pub fn normalize_msisdn(raw: &str, default_country_code: &str) -> Result<String, PaySwitchError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if stripped.is_empty() || !stripped.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PaySwitchError::InvalidAddress(format!(
            "invalid MSISDN '{}': must contain digits only",
            raw
        )));
    }
    let normalized = if let Some(rest) = stripped.strip_prefix('0') {
        format!("{}{}", default_country_code, rest)
    } else {
        stripped.to_string()
    };
    if !(10..=15).contains(&normalized.len()) {
        return Err(PaySwitchError::InvalidAddress(format!(
            "invalid MSISDN '{}': normalized length {} out of range [10, 15]",
            raw,
            normalized.len()
        )));
    }
    Ok(normalized)
}

fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Parses a decimal string like `"1500.50"` or `"1,500.50"` into atomic units for `currency`.
pub fn parse_decimal_to_atomic(raw: &str, currency: Currency) -> Result<Amount, PaySwitchError> {
    let cleaned: String = raw
        .trim()
        .trim_matches('"')
        .chars()
        .filter(|c| *c != ',')
        .collect();
    if cleaned.is_empty() {
        return Err(PaySwitchError::InvalidRailRequest(
            "empty amount string".into(),
        ));
    }
    let prec = currency.precision() as usize;
    let mut parts = cleaned.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(PaySwitchError::InvalidRailRequest(format!(
            "invalid decimal amount '{}'",
            raw
        )));
    }
    let whole: u128 = whole_str
        .parse()
        .map_err(|_| PaySwitchError::InvalidRailRequest(format!("invalid amount '{}'", raw)))?;
    let frac_val: u128 = match frac_str {
        None => 0,
        Some(f) => {
            if f.len() > prec && f[prec..].bytes().any(|b| b != b'0') {
                return Err(PaySwitchError::InvalidRailRequest(format!(
                    "amount '{}' exceeds precision {} for {}",
                    raw, prec, currency
                )));
            }
            let mut padded = f.chars().take(prec).collect::<String>();
            while padded.len() < prec {
                padded.push('0');
            }
            if padded.is_empty() {
                0
            } else {
                padded.parse().map_err(|_| {
                    PaySwitchError::InvalidRailRequest(format!("invalid fraction '{}'", raw))
                })?
            }
        }
    };
    let mult = currency.atomic_multiplier();
    let total = whole
        .checked_mul(mult)
        .and_then(|w| w.checked_add(frac_val))
        .ok_or(PaySwitchError::Overflow)?;
    Ok(Amount(total))
}

#[derive(Debug, Clone)]
pub struct MpesaConfig {
    pub short_code: String,
    pub passkey: String,
    pub callback_url: String,
    pub sandbox: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MpesaStkPushRequest {
    pub business_short_code: String,
    pub password: String,
    pub timestamp: String,
    pub transaction_type: String,
    pub amount: u64,
    pub party_a: String,
    pub party_b: String,
    pub phone_number: String,
    #[serde(rename = "CallBackURL")]
    pub callback_url: String,
    pub account_reference: String,
    pub transaction_desc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MpesaB2cRequest {
    pub initiator_name: String,
    pub security_credential: String,
    #[serde(rename = "CommandID")]
    pub command_id: String,
    pub amount: u64,
    pub party_a: String,
    pub party_b: String,
    pub remarks: String,
    #[serde(rename = "QueueTimeOutURL")]
    pub queue_timeout_url: String,
    #[serde(rename = "ResultURL")]
    pub result_url: String,
    pub occasion: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpesaStkCallbackResult {
    pub merchant_request_id: String,
    pub checkout_request_id: String,
    pub result_code: i32,
    pub result_desc: String,
    pub mpesa_receipt_number: Option<String>,
    pub amount_atomic: Option<u128>,
    pub phone_number: Option<String>,
}

#[derive(Clone)]
pub struct MpesaDarajaAdapter {
    pub config: MpesaConfig,
}

impl MpesaDarajaAdapter {
    pub fn new(config: MpesaConfig) -> Self {
        Self { config }
    }

    pub fn base_url(&self) -> &'static str {
        if self.config.sandbox {
            "https://sandbox.safaricom.co.ke"
        } else {
            "https://api.safaricom.co.ke"
        }
    }

    pub fn stk_push_password(&self, timestamp_yyyymmddhhmmss: &str) -> String {
        let raw = format!(
            "{}{}{}",
            self.config.short_code, self.config.passkey, timestamp_yyyymmddhhmmss
        );
        base64_encode(raw.as_bytes())
    }

    pub fn build_stk_push_request(
        &self,
        phone_msisdn: &str,
        amount_whole_kes: u64,
        account_ref: &str,
        desc: &str,
        timestamp: &str,
    ) -> Result<MpesaStkPushRequest, PaySwitchError> {
        if amount_whole_kes == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "M-Pesa STK push amount must be >= 1 KES".into(),
            ));
        }
        let msisdn = normalize_msisdn(phone_msisdn, "254")?;
        Ok(MpesaStkPushRequest {
            business_short_code: self.config.short_code.clone(),
            password: self.stk_push_password(timestamp),
            timestamp: timestamp.to_string(),
            transaction_type: "CustomerPayBillOnline".to_string(),
            amount: amount_whole_kes,
            party_a: msisdn.clone(),
            party_b: self.config.short_code.clone(),
            phone_number: msisdn,
            callback_url: self.config.callback_url.clone(),
            account_reference: account_ref.chars().take(12).collect(),
            transaction_desc: desc.chars().take(13).collect(),
        })
    }

    pub fn build_b2c_payout_request(
        &self,
        initiator_name: &str,
        security_credential: &str,
        phone_msisdn: &str,
        amount_whole_kes: u64,
        remarks: &str,
        occasion: &str,
    ) -> Result<MpesaB2cRequest, PaySwitchError> {
        if amount_whole_kes == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "M-Pesa B2C amount must be >= 1 KES".into(),
            ));
        }
        let msisdn = normalize_msisdn(phone_msisdn, "254")?;
        Ok(MpesaB2cRequest {
            initiator_name: initiator_name.to_string(),
            security_credential: security_credential.to_string(),
            command_id: "BusinessPayment".to_string(),
            amount: amount_whole_kes,
            party_a: self.config.short_code.clone(),
            party_b: msisdn,
            remarks: remarks.to_string(),
            queue_timeout_url: format!("{}/timeout", self.config.callback_url),
            result_url: self.config.callback_url.clone(),
            occasion: occasion.to_string(),
        })
    }

    /// Parses Safaricom Daraja STK Push callback JSON (`Body.stkCallback`).
    pub fn parse_stk_callback(payload: &str) -> Result<MpesaStkCallbackResult, PaySwitchError> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("invalid M-Pesa callback JSON: {}", e))
        })?;
        let cb = v
            .get("Body")
            .and_then(|b| b.get("stkCallback"))
            .ok_or_else(|| {
                PaySwitchError::InvalidRailRequest("missing Body.stkCallback in payload".into())
            })?;
        let merchant_request_id = cb
            .get("MerchantRequestID")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let checkout_request_id = cb
            .get("CheckoutRequestID")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let result_code = cb
            .get("ResultCode")
            .and_then(|x| x.as_i64())
            .ok_or_else(|| {
                PaySwitchError::InvalidRailRequest("missing ResultCode in stkCallback".into())
            })? as i32;
        let result_desc = cb
            .get("ResultDesc")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();

        let mut receipt = None;
        let mut amount_atomic = None;
        let mut phone_number = None;

        if let Some(items) = cb
            .get("CallbackMetadata")
            .and_then(|m| m.get("Item"))
            .and_then(|a| a.as_array())
        {
            for item in items {
                let name = item.get("Name").and_then(|n| n.as_str()).unwrap_or("");
                let val = item.get("Value");
                match name {
                    "MpesaReceiptNumber" => {
                        receipt = val.and_then(|x| x.as_str()).map(|s| s.to_string());
                    }
                    "Amount" => {
                        if let Some(n) = val.and_then(|x| x.as_f64()) {
                            let rounded = (n * 100.0).round();
                            if rounded >= 0.0 {
                                amount_atomic = Some(rounded as u128);
                            }
                        }
                    }
                    "PhoneNumber" => {
                        phone_number = val.and_then(|x| {
                            x.as_str()
                                .map(|s| s.to_string())
                                .or_else(|| x.as_u64().map(|u| u.to_string()))
                        });
                    }
                    _ => {}
                }
            }
        }

        Ok(MpesaStkCallbackResult {
            merchant_request_id,
            checkout_request_id,
            result_code,
            result_desc,
            mpesa_receipt_number: receipt,
            amount_atomic,
            phone_number,
        })
    }
}

impl RailAdapter for MpesaDarajaAdapter {
    fn rail_name(&self) -> &'static str {
        "mpesa-daraja"
    }

    fn supports_currency(&self, currency: Currency) -> bool {
        matches!(currency, Currency::KES | Currency::TZS)
    }
}

/// Parses a Safaricom M-Pesa Portal CSV statement:
/// `Receipt No.,Completion Time,Details,Transaction Status,Paid In,Withdrawn,Balance`
pub fn parse_mpesa_statement_csv(
    csv: &str,
    currency: Currency,
) -> Result<Vec<StatementEntry>, PaySwitchError> {
    let mut entries = Vec::new();
    for (line_no, raw_line) in csv.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Receipt No.") || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if cols.len() < 6 {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "M-Pesa CSV line {} has {} columns, expected >= 6",
                line_no + 1,
                cols.len()
            )));
        }
        let receipt = cols[0].trim_matches('"');
        let ts_str = cols[1].trim_matches('"');
        let status = cols[3].trim_matches('"');
        if !status.eq_ignore_ascii_case("Completed") {
            continue;
        }
        let paid_in = cols[4].trim_matches('"');
        let withdrawn = cols[5].trim_matches('"');
        let amt_str = if !paid_in.is_empty() && paid_in != "0" && paid_in != "0.00" {
            paid_in
        } else {
            withdrawn
        };
        let amount = parse_decimal_to_atomic(amt_str, currency)?;
        let settled_at = DateTime::parse_from_rfc3339(ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .or_else(|_| {
                NaiveDateTime::parse_from_str(ts_str, "%Y-%m-%d %H:%M:%S")
                    .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc))
            })
            .unwrap_or_else(|_| Utc::now());

        entries.push(StatementEntry {
            external_ref: receipt.to_string(),
            amount,
            currency,
            settled_at,
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone)]
pub struct MtnMomoConfig {
    pub subscription_key: String,
    pub target_environment: String,
    pub sandbox: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtnParty {
    #[serde(rename = "partyIdType")]
    pub party_id_type: String,
    #[serde(rename = "partyId")]
    pub party_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtnTransferPayload {
    pub amount: String,
    pub currency: String,
    #[serde(rename = "externalId")]
    pub external_id: String,
    pub party: MtnParty,
    #[serde(rename = "payerMessage")]
    pub payer_message: String,
    #[serde(rename = "payeeNote")]
    pub payee_note: String,
}

#[derive(Clone)]
pub struct MtnMomoAdapter {
    pub config: MtnMomoConfig,
}

impl MtnMomoAdapter {
    pub fn new(config: MtnMomoConfig) -> Self {
        Self { config }
    }

    pub fn base_url(&self) -> &'static str {
        if self.config.sandbox {
            "https://sandbox.momodeveloper.mtn.com"
        } else {
            "https://momodeveloper.mtn.com"
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_request_to_pay(
        &self,
        external_id: &str,
        phone_msisdn: &str,
        default_cc: &str,
        amount_atomic: u128,
        currency: Currency,
        payer_message: &str,
        payee_note: &str,
    ) -> Result<MtnTransferPayload, PaySwitchError> {
        if !self.supports_currency(currency) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "MTN MoMo does not support currency {}",
                currency
            )));
        }
        if amount_atomic == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "MTN MoMo amount must be > 0".into(),
            ));
        }
        let msisdn = normalize_msisdn(phone_msisdn, default_cc)?;
        let amount_str = if currency.precision() == 0 {
            amount_atomic.to_string()
        } else {
            currency.format_atomic(amount_atomic)
        };
        Ok(MtnTransferPayload {
            amount: amount_str,
            currency: if self.config.sandbox {
                "EUR".to_string()
            } else {
                currency.to_string()
            },
            external_id: external_id.to_string(),
            party: MtnParty {
                party_id_type: "MSISDN".to_string(),
                party_id: msisdn,
            },
            payer_message: payer_message.to_string(),
            payee_note: payee_note.to_string(),
        })
    }
}

impl RailAdapter for MtnMomoAdapter {
    fn rail_name(&self) -> &'static str {
        "mtn-momo"
    }

    fn supports_currency(&self, currency: Currency) -> bool {
        matches!(
            currency,
            Currency::UGX | Currency::GHS | Currency::EUR | Currency::USD
        )
    }
}

fn parse_currency_str(s: &str) -> Result<Currency, PaySwitchError> {
    match s.trim().to_ascii_uppercase().as_str() {
        "USD" => Ok(Currency::USD),
        "EUR" => Ok(Currency::EUR),
        "GBP" => Ok(Currency::GBP),
        "BDT" => Ok(Currency::BDT),
        "SGD" => Ok(Currency::SGD),
        "KES" => Ok(Currency::KES),
        "UGX" => Ok(Currency::UGX),
        "TZS" => Ok(Currency::TZS),
        "GHS" => Ok(Currency::GHS),
        "USDC" => Ok(Currency::USDC),
        "BTC" => Ok(Currency::BTC),
        other => Err(PaySwitchError::InvalidRailRequest(format!(
            "unsupported currency '{}' in statement",
            other
        ))),
    }
}

/// Parses an MTN MoMo Partner CSV statement:
/// `Transaction ID,Date,Type,Status,Amount,Currency,External ID`
pub fn parse_mtn_momo_statement_csv(csv: &str) -> Result<Vec<StatementEntry>, PaySwitchError> {
    let mut entries = Vec::new();
    for (line_no, raw_line) in csv.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Transaction ID") || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if cols.len() < 7 {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "MTN MoMo CSV line {} has {} columns, expected >= 7",
                line_no + 1,
                cols.len()
            )));
        }
        let status = cols[3].trim_matches('"');
        if !status.eq_ignore_ascii_case("SUCCESSFUL") && !status.eq_ignore_ascii_case("COMPLETED") {
            continue;
        }
        let currency = parse_currency_str(cols[5].trim_matches('"'))?;
        let amount = parse_decimal_to_atomic(cols[4].trim_matches('"'), currency)?;
        let ext_id = cols[6].trim_matches('"');
        let tx_id = cols[0].trim_matches('"');
        let external_ref = if !ext_id.is_empty() { ext_id } else { tx_id };
        let ts_str = cols[1].trim_matches('"');
        let settled_at = DateTime::parse_from_rfc3339(ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .or_else(|_| {
                NaiveDateTime::parse_from_str(ts_str, "%Y-%m-%d %H:%M:%S")
                    .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc))
            })
            .unwrap_or_else(|_| Utc::now());

        entries.push(StatementEntry {
            external_ref: external_ref.to_string(),
            amount,
            currency,
            settled_at,
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone, Deserialize)]
pub struct MtnMomoCallback {
    #[serde(rename = "externalId")]
    pub external_id: String,
    pub status: String,
    #[serde(rename = "financialTransactionId")]
    pub financial_transaction_id: Option<String>,
}

/// Async HTTP client for Safaricom M-Pesa Daraja sandbox/live APIs.
#[derive(Clone)]
pub struct MpesaDarajaClient {
    http: reqwest::Client,
    adapter: MpesaDarajaAdapter,
    consumer_key: String,
    consumer_secret: String,
}

impl std::fmt::Debug for MpesaDarajaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MpesaDarajaClient")
            .field("base_url", &self.adapter.base_url())
            .field("short_code", &self.adapter.config.short_code)
            .finish()
    }
}

impl MpesaDarajaClient {
    pub fn new(
        config: MpesaConfig,
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
    ) -> Result<Self, PaySwitchError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("http client init: {}", e)))?;
        Ok(Self {
            http,
            adapter: MpesaDarajaAdapter::new(config),
            consumer_key: consumer_key.into(),
            consumer_secret: consumer_secret.into(),
        })
    }

    pub fn base_url(&self) -> &'static str {
        self.adapter.base_url()
    }

    pub async fn fetch_oauth_token(&self) -> Result<String, PaySwitchError> {
        let creds =
            base64_encode(format!("{}:{}", self.consumer_key, self.consumer_secret).as_bytes());
        let url = format!(
            "{}/oauth/v1/generate?grant_type=client_credentials",
            self.adapter.base_url()
        );
        let resp = self
            .http
            .get(&url)
            .header("Authorization", format!("Basic {}", creds))
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("daraja oauth: {}", e)))?;
        let status = resp.status();
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("daraja oauth json: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "daraja oauth HTTP {}: {}",
                status, body
            )));
        }
        body.get("access_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| PaySwitchError::InvalidRailRequest("missing access_token".into()))
    }

    pub async fn send_stk_push(
        &self,
        access_token: &str,
        req: &MpesaStkPushRequest,
    ) -> Result<serde_json::Value, PaySwitchError> {
        let url = format!(
            "{}/mpesa/stkpush/v1/processrequest",
            self.adapter.base_url()
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("daraja stkpush: {}", e)))?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("daraja stkpush json: {}", e))
        })?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "daraja stkpush HTTP {}: {}",
                status, body
            )));
        }
        Ok(body)
    }

    pub async fn send_b2c_payout(
        &self,
        access_token: &str,
        req: &MpesaB2cRequest,
    ) -> Result<serde_json::Value, PaySwitchError> {
        let url = format!("{}/mpesa/b2c/v3/paymentrequest", self.adapter.base_url());
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("daraja b2c: {}", e)))?;
        let status = resp.status();
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("daraja b2c json: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "daraja b2c HTTP {}: {}",
                status, body
            )));
        }
        Ok(body)
    }
}

/// Async HTTP client for MTN MoMo Collection/Disbursement sandbox/live APIs.
#[derive(Clone)]
pub struct MtnMomoClient {
    http: reqwest::Client,
    adapter: MtnMomoAdapter,
    api_user: String,
    api_key: String,
}

impl std::fmt::Debug for MtnMomoClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtnMomoClient")
            .field("base_url", &self.adapter.base_url())
            .field(
                "target_environment",
                &self.adapter.config.target_environment,
            )
            .finish()
    }
}

impl MtnMomoClient {
    pub fn new(
        config: MtnMomoConfig,
        api_user: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, PaySwitchError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("http client init: {}", e)))?;
        Ok(Self {
            http,
            adapter: MtnMomoAdapter::new(config),
            api_user: api_user.into(),
            api_key: api_key.into(),
        })
    }

    pub fn base_url(&self) -> &'static str {
        self.adapter.base_url()
    }

    pub async fn fetch_access_token(&self) -> Result<String, PaySwitchError> {
        let creds = base64_encode(format!("{}:{}", self.api_user, self.api_key).as_bytes());
        let url = format!("{}/collection/token/", self.adapter.base_url());
        let resp = self
            .http
            .post(&url)
            .header("Authorization", format!("Basic {}", creds))
            .header(
                "Ocp-Apim-Subscription-Key",
                &self.adapter.config.subscription_key,
            )
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("momo token: {}", e)))?;
        let status = resp.status();
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("momo token json: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "momo token HTTP {}: {}",
                status, body
            )));
        }
        body.get("access_token")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| PaySwitchError::InvalidRailRequest("missing access_token".into()))
    }

    pub async fn request_to_pay(
        &self,
        access_token: &str,
        reference_id: &str,
        payload: &MtnTransferPayload,
    ) -> Result<(), PaySwitchError> {
        let url = format!("{}/collection/v1_0/requesttopay", self.adapter.base_url());
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .header("X-Reference-Id", reference_id)
            .header(
                "X-Target-Environment",
                &self.adapter.config.target_environment,
            )
            .header(
                "Ocp-Apim-Subscription-Key",
                &self.adapter.config.subscription_key,
            )
            .json(payload)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("momo rtp: {}", e)))?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "momo rtp HTTP {}: {}",
                status, txt
            )));
        }
        Ok(())
    }
}
