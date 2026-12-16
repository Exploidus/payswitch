use std::time::Duration;

use reqwest::Client;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::adapters::iso8583::Iso8583Message;
use crate::error::PaySwitchError;

/// Whole-request deadline for HTTP node calls.
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for a complete ISO 8583 TCP exchange (connect + write + read).
const TCP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP client with bounded connect/total timeouts, so a hung node cannot stall a payout forever.
fn http_client() -> Client {
    Client::builder()
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .build()
        .unwrap_or_else(|_| Client::new())
}

/// JSON-RPC 2.0 request builder for `bitcoind` (`getblockchaininfo`, `getrawtransaction`, `sendrawtransaction`).
pub fn build_bitcoind_rpc(method: &str, params: Value, id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    })
}

/// LND REST `/v1/channels/transactions` payment request payload.
pub fn build_lnd_pay_payload(payment_request: &str, fee_limit_sats: u64) -> Value {
    json!({
        "payment_request": payment_request,
        "fee_limit": { "fixed": fee_limit_sats.to_string() }
    })
}

#[derive(Clone)]
pub struct BitcoindRpcClient {
    http: Client,
    endpoint: String,
    rpc_user: Option<String>,
    rpc_password: Option<String>,
}

impl BitcoindRpcClient {
    pub fn new(
        endpoint: impl Into<String>,
        rpc_user: Option<String>,
        rpc_password: Option<String>,
    ) -> Self {
        Self {
            http: http_client(),
            endpoint: endpoint.into(),
            rpc_user,
            rpc_password,
        }
    }

    pub async fn call(
        &self,
        method: &str,
        params: Value,
        id: u64,
    ) -> Result<Value, PaySwitchError> {
        let payload = build_bitcoind_rpc(method, params, id);
        let mut req = self.http.post(&self.endpoint).json(&payload);
        if let Some(ref user) = self.rpc_user {
            req = req.basic_auth(user, self.rpc_password.as_deref());
        }
        let resp = req.send().await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("bitcoind rpc error: {}", e))
        })?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("bitcoind rpc decode: {}", e))
        })?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "bitcoind rpc HTTP {}: {}",
                status, body
            )));
        }
        if let Some(err) = body.get("error").filter(|v| !v.is_null()) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "bitcoind rpc error: {}",
                err
            )));
        }
        Ok(body)
    }
}

#[derive(Clone)]
pub struct LndRestClient {
    http: Client,
    base_url: String,
    macaroon_hex: String,
}

impl LndRestClient {
    pub fn new(base_url: impl Into<String>, macaroon_hex: impl Into<String>) -> Self {
        Self {
            http: http_client(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            macaroon_hex: macaroon_hex.into(),
        }
    }

    pub async fn pay_invoice(
        &self,
        payment_request: &str,
        fee_limit_sats: u64,
    ) -> Result<Value, PaySwitchError> {
        let url = format!("{}/v1/channels/transactions", self.base_url);
        let payload = build_lnd_pay_payload(payment_request, fee_limit_sats);
        let resp = self
            .http
            .post(&url)
            .header("Grpc-Metadata-macaroon", &self.macaroon_hex)
            .json(&payload)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("lnd rest error: {}", e)))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("lnd rest decode: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "lnd rest HTTP {}: {}",
                status, body
            )));
        }
        Ok(body)
    }
}

#[derive(Clone)]
pub struct EvmJsonRpcClient {
    http: Client,
    rpc_url: String,
}

impl EvmJsonRpcClient {
    pub fn new(rpc_url: impl Into<String>) -> Self {
        Self {
            http: http_client(),
            rpc_url: rpc_url.into(),
        }
    }

    pub async fn get_transaction_receipt(&self, tx_hash: &str) -> Result<Value, PaySwitchError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionReceipt",
            "params": [tx_hash]
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("evm rpc error: {}", e)))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("evm rpc decode: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "evm rpc HTTP {}: {}",
                status, body
            )));
        }
        if let Some(err) = body.get("error").filter(|v| !v.is_null()) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "evm rpc error: {}",
                err
            )));
        }
        Ok(body)
    }

    pub async fn get_block_number(&self) -> Result<u64, PaySwitchError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_blockNumber",
            "params": []
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("evm rpc error: {}", e)))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("evm rpc decode: {}", e)))?;
        if !status.is_success() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "evm rpc HTTP {}: {}",
                status, body
            )));
        }
        if let Some(err) = body.get("error").filter(|v| !v.is_null()) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "evm rpc error: {}",
                err
            )));
        }
        let hex = body["result"].as_str().ok_or_else(|| {
            PaySwitchError::InvalidRailRequest("missing eth_blockNumber result".into())
        })?;
        u64::from_str_radix(hex.trim_start_matches("0x"), 16).map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("invalid blockNumber hex: {}", e))
        })
    }
}

/// Sends and receives 2-byte big-endian length-prefixed ISO 8583 frames over TCP.
pub struct Iso8583TcpClient;

impl Iso8583TcpClient {
    pub async fn exchange(
        addr: &str,
        request: &Iso8583Message,
    ) -> Result<Iso8583Message, PaySwitchError> {
        tokio::time::timeout(TCP_EXCHANGE_TIMEOUT, Self::exchange_inner(addr, request))
            .await
            .map_err(|_| {
                PaySwitchError::InvalidRailRequest("iso8583 tcp exchange timed out".into())
            })?
    }

    async fn exchange_inner(
        addr: &str,
        request: &Iso8583Message,
    ) -> Result<Iso8583Message, PaySwitchError> {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("iso8583 tcp connect: {}", e))
        })?;
        let frame = request.pack();
        let len = u16::try_from(frame.len()).map_err(|_| {
            PaySwitchError::InvalidRailRequest("iso8583 frame exceeds 64KiB".into())
        })?;
        stream.write_all(&len.to_be_bytes()).await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("iso8583 tcp write len: {}", e))
        })?;
        stream.write_all(&frame).await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("iso8583 tcp write body: {}", e))
        })?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("iso8583 tcp read len: {}", e))
        })?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).await.map_err(|e| {
            PaySwitchError::InvalidRailRequest(format!("iso8583 tcp read body: {}", e))
        })?;
        Iso8583Message::unpack(&resp_buf)
    }
}
