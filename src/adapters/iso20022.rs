// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ledger::Amount;

/// Escapes text for use in XML element content and attribute values.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Control characters other than TAB/LF/CR are illegal in XML 1.0.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// BIC8 or BIC11: 4 letters (bank) + 2 letters (country) + 2 alphanumerics (location)
/// + optional 3 alphanumerics (branch).
fn is_valid_bic(bic: &str) -> bool {
    let b = bic.as_bytes();
    (b.len() == 8 || b.len() == 11)
        && b[..6].iter().all(|c| c.is_ascii_alphabetic())
        && b[6..].iter().all(|c| c.is_ascii_alphanumeric())
}

/// Financial Institutional Customer Credit Transfer message according to ISO 20022 pacs.008.001.10.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pacs008CreditTransfer {
    pub message_id: String,
    pub creation_date_time: DateTime<Utc>,
    pub end_to_end_id: String,
    pub instructing_bic: String,
    pub debtor_name: String,
    pub debtor_account_iban: String,
    pub instructed_amount: Amount,
    pub currency: Currency,
    pub creditor_bic: String,
    pub creditor_name: String,
    pub creditor_account: String,
    pub remittance_information: Option<String>,
}

/// Payment Status Report according to ISO 20022 pacs.002.001.12.
///
/// Data model only: this crate does not generate or consume pacs.002 messages yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pacs002StatusReport {
    pub original_message_id: String,
    pub original_end_to_end_id: String,
    pub transaction_status: TransactionStatus,
    pub status_reason_code: Option<String>,
    pub clearing_timestamp: DateTime<Utc>,
    pub internal_ledger_tx: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// Accepted Settlement Completed (ACTC)
    AcceptedSettlementCompleted,
    /// Pending Settlement (PDNG)
    PendingSettlement,
    /// Rejected / Failed (RJCT)
    Rejected,
}

impl Pacs008CreditTransfer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        instructing_bic: impl Into<String>,
        debtor_name: impl Into<String>,
        debtor_account_iban: impl Into<String>,
        instructed_amount: Amount,
        currency: Currency,
        creditor_bic: impl Into<String>,
        creditor_name: impl Into<String>,
        creditor_account: impl Into<String>,
        remittance: Option<String>,
    ) -> Self {
        let now = Utc::now();
        // ISO 20022 Max35Text: 5 + 14 + 12 = 31 chars for MsgId, 3 + 32 = 35 for EndToEndId.
        let message_id = format!(
            "PAYSW{}{}",
            now.format("%Y%m%d%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..12]
        );
        let end_to_end_id = format!("E2E{}", Uuid::new_v4().simple());

        Self {
            message_id,
            creation_date_time: now,
            end_to_end_id,
            instructing_bic: instructing_bic.into(),
            debtor_name: debtor_name.into(),
            debtor_account_iban: debtor_account_iban.into(),
            instructed_amount,
            currency,
            creditor_bic: creditor_bic.into(),
            creditor_name: creditor_name.into(),
            creditor_account: creditor_account.into(),
            remittance_information: remittance,
        }
    }

    /// Validates message conformance against ISO 20022 constraints.
    pub fn validate(&self) -> Result<(), PaySwitchError> {
        let invalid = |m: &str| PaySwitchError::InvalidRailRequest(m.to_string());

        if !is_valid_bic(self.instructing_bic.trim()) || !is_valid_bic(self.creditor_bic.trim()) {
            return Err(invalid(
                "BIC must be 8 or 11 characters (e.g. DEUTDEFF, CITIUS33XXX)",
            ));
        }
        if self.instructed_amount.0 == 0 {
            return Err(invalid("Transaction amount must be strictly positive"));
        }
        if self.message_id.trim().is_empty() || self.message_id.len() > 35 {
            return Err(invalid("MsgId must be 1..=35 characters"));
        }
        if self.end_to_end_id.trim().is_empty() || self.end_to_end_id.len() > 35 {
            return Err(invalid("EndToEndId must be 1..=35 characters"));
        }
        if self.debtor_name.trim().is_empty() || self.creditor_name.trim().is_empty() {
            return Err(invalid("Debtor and creditor names are required"));
        }
        if self.debtor_account_iban.trim().is_empty() || self.creditor_account.trim().is_empty() {
            return Err(invalid("Debtor and creditor accounts are required"));
        }
        if let Some(r) = &self.remittance_information {
            if r.chars().count() > 140 {
                return Err(invalid("Remittance information exceeds 140 characters"));
            }
        }
        Ok(())
    }

    /// Serialises the message. All values are XML-escaped and the amount is rendered as a
    /// decimal in major units (e.g. `250.00`), as ISO 20022 requires.
    pub fn to_xml(&self) -> String {
        let remittance = self
            .remittance_information
            .as_deref()
            .map(|r| format!("<RmtInf><Ustrd>{}</Ustrd></RmtInf>", xml_escape(r)))
            .unwrap_or_default();
        format!(
            "<Document><FIToFICstmrCdtTrf>\
             <GrpHdr><MsgId>{}</MsgId><CreDtTm>{}</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>\
             <CdtTrfTxInf><PmtId><EndToEndId>{}</EndToEndId></PmtId>\
             <IntrBkSttlmAmt Ccy=\"{}\">{}</IntrBkSttlmAmt>\
             <InstgAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></InstgAgt>\
             <CdtrAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></CdtrAgt>\
             <Dbtr><Nm>{}</Nm></Dbtr><DbtrAcct><Id><IBAN>{}</IBAN></Id></DbtrAcct>\
             <Cdtr><Nm>{}</Nm></Cdtr><CdtrAcct><Id><Othr><Id>{}</Id></Othr></Id></CdtrAcct>\
             {}</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>",
            xml_escape(&self.message_id),
            self.creation_date_time
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            xml_escape(&self.end_to_end_id),
            self.currency,
            self.currency.format_atomic(self.instructed_amount.0),
            xml_escape(&self.instructing_bic),
            xml_escape(&self.creditor_bic),
            xml_escape(&self.debtor_name),
            xml_escape(&self.debtor_account_iban),
            xml_escape(&self.creditor_name),
            xml_escape(&self.creditor_account),
            remittance,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Camt053StatementEntry {
    pub transfer_id: Uuid,
    pub amount: Amount,
    pub is_credit: bool,
    pub booking_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Camt053BankStatement {
    pub statement_id: String,
    pub account_iban: String,
    pub currency: Currency,
    pub closing_balance: Amount,
    pub entries: Vec<Camt053StatementEntry>,
}

impl Camt053BankStatement {
    /// Serialises the statement with escaped values and decimal major-unit amounts.
    pub fn to_xml(&self) -> String {
        let mut ntry = String::new();
        for e in &self.entries {
            let cdt_dbt = if e.is_credit { "CRDT" } else { "DBIT" };
            ntry.push_str(&format!(
                "<Ntry><Amt Ccy=\"{}\">{}</Amt><CdtDbtInd>{}</CdtDbtInd>\
                 <BookgDt><DtTm>{}</DtTm></BookgDt><NtryRef>{}</NtryRef></Ntry>",
                self.currency,
                self.currency.format_atomic(e.amount.0),
                cdt_dbt,
                e.booking_time.to_rfc3339_opts(SecondsFormat::Secs, true),
                e.transfer_id
            ));
        }
        format!(
            "<Document><BkToCstmrStmt><Stmt><Id>{}</Id><Acct><Id><IBAN>{}</IBAN></Id></Acct>\
             <Bal><Amt Ccy=\"{}\">{}</Amt></Bal>{}</Stmt></BkToCstmrStmt></Document>",
            xml_escape(&self.statement_id),
            xml_escape(&self.account_iban),
            self.currency,
            self.currency.format_atomic(self.closing_balance.0),
            ntry
        )
    }
}

/// Financial Institution Credit Transfer (ISO 20022 pacs.009.001.10) for RTGS/interbank clearing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pacs009InstitutionTransfer {
    pub message_id: String,
    pub end_to_end_id: String,
    pub instructing_bic: String,
    pub instructed_bic: String,
    pub settlement_amount: Amount,
    pub currency: Currency,
    pub settlement_method: String,
}

impl Pacs009InstitutionTransfer {
    pub fn validate(&self) -> Result<(), PaySwitchError> {
        if self.message_id.is_empty() || self.message_id.len() > 35 {
            return Err(PaySwitchError::InvalidRailRequest(
                "Invalid pacs.009 message_id (must be 1..=35 chars)".into(),
            ));
        }
        if self.end_to_end_id.is_empty() || self.end_to_end_id.len() > 35 {
            return Err(PaySwitchError::InvalidRailRequest(
                "Invalid pacs.009 end_to_end_id (must be 1..=35 chars)".into(),
            ));
        }
        if !is_valid_bic(&self.instructing_bic) || !is_valid_bic(&self.instructed_bic) {
            return Err(PaySwitchError::InvalidRailRequest(
                "Invalid BIC format for pacs.009 (expected BIC8 or BIC11)".into(),
            ));
        }
        if !matches!(
            self.settlement_method.as_str(),
            "INDA" | "INGA" | "CLRG" | "COVE"
        ) {
            return Err(PaySwitchError::InvalidRailRequest(
                "Invalid pacs.009 settlement_method (expected INDA, INGA, CLRG, or COVE)".into(),
            ));
        }
        if self.settlement_amount.0 == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "pacs.009 amount cannot be zero".into(),
            ));
        }
        Ok(())
    }

    pub fn to_xml(&self) -> String {
        format!(
            "<Document><FICdtTrf><GrpHdr><MsgId>{}</MsgId><SttlmInf><SttlmMtd>{}</SttlmMtd></SttlmInf></GrpHdr>\
             <CdtTrfTxInf><PmtId><EndToEndId>{}</EndToEndId></PmtId>\
             <IntrBkSttlmAmt Ccy=\"{}\">{}</IntrBkSttlmAmt>\
             <InstgAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></InstgAgt>\
             <InstdAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></InstdAgt>\
             </CdtTrfTxInf></FICdtTrf></Document>",
            xml_escape(&self.message_id),
            xml_escape(&self.settlement_method),
            xml_escape(&self.end_to_end_id),
            self.currency,
            self.currency.format_atomic(self.settlement_amount.0),
            xml_escape(&self.instructing_bic),
            xml_escape(&self.instructed_bic),
        )
    }
}
