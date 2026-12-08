use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ledger::{Amount, Ledger, Transfer};
use uuid::Uuid;

/// Maximum platform fee: 100.00% expressed in basis points.
pub const MAX_FEE_BPS: u128 = 10_000;

pub struct CrossBorderRoute {
    pub source_currency: Currency,
    pub target_currency: Currency,
    /// Exchange rate represented as atomic ratio (e.g. 1 USD = 120.50 BDT -> 12050 / 100).
    pub rate_numerator: u128,
    pub rate_denominator: u128,
    /// Platform switching fee basis points (e.g. 80 bps = 0.80%). Must be <= 10_000.
    pub fee_bps: u128,
}

impl CrossBorderRoute {
    pub fn new(
        source_currency: Currency,
        target_currency: Currency,
        rate_numerator: u128,
        rate_denominator: u128,
        fee_bps: u128,
    ) -> Self {
        Self {
            source_currency,
            target_currency,
            rate_numerator,
            rate_denominator,
            fee_bps,
        }
    }

    /// Rejects routes that would divide by zero or charge more than 100% fee.
    pub fn validate(&self) -> Result<(), PaySwitchError> {
        if self.fee_bps > MAX_FEE_BPS {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "fee_bps {} exceeds maximum {}",
                self.fee_bps, MAX_FEE_BPS
            )));
        }
        if self.rate_denominator == 0 || self.rate_numerator == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "exchange rate numerator and denominator must be non-zero".into(),
            ));
        }
        Ok(())
    }

    /// Calculates net target atomic amount and platform processing fee.
    /// Returns `(target_amount, fee)`; the fee is always <= `source_amount`.
    pub fn convert(&self, source_amount: Amount) -> Result<(Amount, Amount), PaySwitchError> {
        self.validate()?;

        // Fee = source_amount * fee_bps / 10000
        let fee = source_amount
            .0
            .checked_mul(self.fee_bps)
            .ok_or(PaySwitchError::Overflow)?
            / 10_000;
        // fee_bps <= 10_000 guarantees fee <= source_amount.
        let net_source = source_amount.0 - fee;

        // Target = net_source * rate_numerator / rate_denominator
        let target_amount = net_source
            .checked_mul(self.rate_numerator)
            .ok_or(PaySwitchError::Overflow)?
            / self.rate_denominator;

        Ok((Amount(target_amount), Amount(fee)))
    }
}

pub struct PaymentRouter<'a> {
    ledger: &'a Ledger,
}

impl<'a> PaymentRouter<'a> {
    pub fn new(ledger: &'a Ledger) -> Self {
        Self { ledger }
    }

    /// Dispatches an atomic cross-border settlement from Inbound Nostro to the platform fee
    /// account and the merchant. Both legs are applied as one atomic, journaled batch:
    /// if the merchant leg cannot be executed, the fee is not taken either.
    ///
    /// Returns the merchant transfer and the quoted target-currency amount. The target-currency
    /// amount is informational only; no target-currency leg is booked by this ledger.
    pub fn route_cross_border_settlement(
        &self,
        inbound_nostro_id: Uuid,
        platform_fee_id: Uuid,
        merchant_account_id: Uuid,
        inbound_amount: Amount,
        route: &CrossBorderRoute,
    ) -> Result<(Transfer, Amount), PaySwitchError> {
        let (converted_amount, fee_amount) = route.convert(inbound_amount)?;
        let net_amount = Amount(inbound_amount.0 - fee_amount.0);

        let mut legs: Vec<(Uuid, Amount)> = Vec::with_capacity(2);
        if fee_amount.0 > 0 {
            legs.push((platform_fee_id, fee_amount));
        }
        legs.push((merchant_account_id, net_amount));

        let mut transfers =
            self.ledger
                .execute_batch(inbound_nostro_id, &legs, route.source_currency)?;
        let merchant_transfer = transfers
            .pop()
            .ok_or_else(|| PaySwitchError::Internal("empty settlement batch".into()))?;

        Ok((merchant_transfer, converted_amount))
    }

    /// Phase 1 (Reserve): places a two-phase hold on the source account for a cross-border FX settlement.
    pub fn reserve_cross_border_settlement(
        &self,
        inbound_nostro_id: Uuid,
        merchant_account_id: Uuid,
        inbound_amount: Amount,
        route: &CrossBorderRoute,
    ) -> Result<PendingFxSettlement, PaySwitchError> {
        route.validate()?;
        let (converted_amount, fee_amount) = route.convert(inbound_amount)?;
        let net_source = Amount(
            inbound_amount
                .0
                .checked_sub(fee_amount.0)
                .ok_or(PaySwitchError::Overflow)?,
        );
        let hold = self.ledger.reserve_hold(
            inbound_nostro_id,
            merchant_account_id,
            net_source,
            route.source_currency,
        )?;
        Ok(PendingFxSettlement {
            hold_transfer_id: hold.id,
            inbound_nostro_id,
            merchant_account_id,
            fee_amount,
            converted_target_amount: converted_amount,
            source_currency: route.source_currency,
            target_currency: route.target_currency,
        })
    }

    /// Phase 2a (Capture): atomically commits the held FX settlement and collects platform fee if > 0.
    pub fn capture_cross_border_settlement(
        &self,
        pending: &PendingFxSettlement,
        platform_fee_id: Option<Uuid>,
    ) -> Result<Transfer, PaySwitchError> {
        if pending.fee_amount.0 > 0 {
            let fee_acc = platform_fee_id.ok_or_else(|| {
                PaySwitchError::InvalidRailRequest(
                    "platform_fee_id is required when fee_amount > 0".into(),
                )
            })?;
            self.ledger.commit_hold_with_fee(
                pending.hold_transfer_id,
                pending.inbound_nostro_id,
                fee_acc,
                pending.fee_amount,
                pending.source_currency,
            )
        } else {
            self.ledger.commit_hold(pending.hold_transfer_id)
        }
    }

    /// Phase 2b (Reverse): voids a pending FX settlement hold cleanly.
    pub fn reverse_cross_border_settlement(
        &self,
        hold_transfer_id: Uuid,
    ) -> Result<Transfer, PaySwitchError> {
        self.ledger.void_hold(hold_transfer_id)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingFxSettlement {
    pub hold_transfer_id: Uuid,
    pub inbound_nostro_id: Uuid,
    pub merchant_account_id: Uuid,
    pub fee_amount: Amount,
    pub converted_target_amount: Amount,
    pub source_currency: Currency,
    pub target_currency: Currency,
}
