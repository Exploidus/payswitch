use thiserror::Error;
use uuid::Uuid;

#[derive(Error, Debug)]
pub enum PaySwitchError {
    #[error("Account not found: {0}")]
    AccountNotFound(Uuid),

    #[error("Insufficient funds in account {0}: requested {1}, available {2}")]
    InsufficientFunds(Uuid, u128, u128),

    #[error("Currency mismatch: expected {0}, got {1}")]
    CurrencyMismatch(String, String),

    #[error("Account is frozen or closed: {0}")]
    AccountSuspended(Uuid),

    #[error("Debit and credit accounts cannot be identical: {0}")]
    IdenticalAccounts(Uuid),

    #[error("Duplicate transfer ID: {0}")]
    DuplicateTransfer(Uuid),

    #[error("Duplicate account ID: {0}")]
    DuplicateAccount(Uuid),

    #[error("Transfer already committed or canceled: {0}")]
    InvalidTransferState(Uuid),

    #[error("Hold expired: {0}")]
    HoldExpired(Uuid),

    #[error("FX quote expired for hold {0}")]
    QuoteExpired(Uuid),

    #[error("FX slippage exceeded tolerance ({max_slippage_bps} bps): expected {expected}, got {actual}")]
    QuoteSlippageExceeded {
        expected: u128,
        actual: u128,
        max_slippage_bps: u128,
    },

    #[error("Amount must be strictly positive")]
    InvalidAmount,

    #[error("Arithmetic overflow")]
    Overflow,

    #[error("Idempotency key '{0}' was already used with different request parameters")]
    IdempotencyKeyReuse(String),

    #[error("Idempotency key must be 1..=128 characters")]
    InvalidIdempotencyKey,

    #[error("Compliance rejection: {0}")]
    Compliance(String),

    #[error("Invalid settlement address: {0}")]
    InvalidAddress(String),

    #[error("Invalid Lightning invoice: {0}")]
    InvalidInvoice(String),

    #[error("Invalid rail request: {0}")]
    InvalidRailRequest(String),

    #[error("Internal engine error: {0}")]
    Internal(String),
}
