use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ledger::{Amount, Ledger, Transfer};
use chrono::{DateTime, Duration, Utc};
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

    /// Places a two-phase hold on the source account for a cross-border FX settlement.
    pub fn reserve_cross_border_settlement(
        &self,
        inbound_nostro_id: Uuid,
        merchant_account_id: Uuid,
        inbound_amount: Amount,
        route: &CrossBorderRoute,
    ) -> Result<PendingFxSettlement, PaySwitchError> {
        self.reserve_fx_internal(
            inbound_nostro_id,
            merchant_account_id,
            inbound_amount,
            route,
            None,
        )
    }

    /// Reserves a cross-border FX settlement hold with an explicit quote/hold TTL.
    pub fn reserve_cross_border_settlement_with_ttl(
        &self,
        inbound_nostro_id: Uuid,
        merchant_account_id: Uuid,
        inbound_amount: Amount,
        route: &CrossBorderRoute,
        quote_ttl_secs: i64,
    ) -> Result<PendingFxSettlement, PaySwitchError> {
        if quote_ttl_secs <= 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "quote_ttl_secs must be positive".into(),
            ));
        }
        let exp = Utc::now() + Duration::seconds(quote_ttl_secs);
        self.reserve_fx_internal(
            inbound_nostro_id,
            merchant_account_id,
            inbound_amount,
            route,
            Some(exp),
        )
    }

    fn reserve_fx_internal(
        &self,
        inbound_nostro_id: Uuid,
        merchant_account_id: Uuid,
        inbound_amount: Amount,
        route: &CrossBorderRoute,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<PendingFxSettlement, PaySwitchError> {
        route.validate()?;
        let (converted_amount, fee_amount) = route.convert(inbound_amount)?;
        let net_source = Amount(
            inbound_amount
                .0
                .checked_sub(fee_amount.0)
                .ok_or(PaySwitchError::Overflow)?,
        );
        let hold = match expires_at {
            Some(exp) => self.ledger.reserve_hold_with_ttl(
                inbound_nostro_id,
                merchant_account_id,
                net_source,
                route.source_currency,
                exp,
            )?,
            None => self.ledger.reserve_hold(
                inbound_nostro_id,
                merchant_account_id,
                net_source,
                route.source_currency,
            )?,
        };
        Ok(PendingFxSettlement {
            hold_transfer_id: hold.id,
            inbound_nostro_id,
            merchant_account_id,
            inbound_amount,
            net_source_amount: net_source,
            fee_amount,
            converted_target_amount: converted_amount,
            source_currency: route.source_currency,
            target_currency: route.target_currency,
            rate_numerator: route.rate_numerator,
            rate_denominator: route.rate_denominator,
            fee_bps: route.fee_bps,
            quote_expires_at: expires_at,
            captured: false,
            refunded_net_source: Amount(0),
            refunded_fee: Amount(0),
            rounding_dust: Amount(0),
        })
    }

    /// Atomically commits the held FX settlement and collects platform fee if > 0.
    pub fn capture_cross_border_settlement(
        &self,
        pending: &PendingFxSettlement,
        platform_fee_id: Option<Uuid>,
    ) -> Result<Transfer, PaySwitchError> {
        if let Some(exp) = pending.quote_expires_at {
            if Utc::now() > exp {
                return Err(PaySwitchError::QuoteExpired(pending.hold_transfer_id));
            }
        }
        self.commit_fx_legs(pending, platform_fee_id)
    }

    /// Captures an FX settlement with quote expiry re-quote and slippage tolerance check (`max_slippage_bps`).
    pub fn capture_cross_border_settlement_with_tolerance(
        &self,
        pending: &mut PendingFxSettlement,
        platform_fee_id: Option<Uuid>,
        current_route: Option<&CrossBorderRoute>,
        max_slippage_bps: u128,
        now: DateTime<Utc>,
    ) -> Result<FxCaptureResult, PaySwitchError> {
        let mut requoted = false;
        let mut slippage_bps = 0u128;
        let mut effective_target = pending.converted_target_amount;

        if let Some(exp) = pending.quote_expires_at {
            if now > exp {
                let route = current_route
                    .ok_or(PaySwitchError::QuoteExpired(pending.hold_transfer_id))?;
                if route.source_currency != pending.source_currency
                    || route.target_currency != pending.target_currency
                {
                    return Err(PaySwitchError::CurrencyMismatch(
                        format!("{}->{}", pending.source_currency, pending.target_currency),
                        format!("{}->{}", route.source_currency, route.target_currency),
                    ));
                }
                let inbound = if pending.inbound_amount.0 > 0 {
                    pending.inbound_amount
                } else {
                    Amount(pending.net_source_amount.0 + pending.fee_amount.0)
                };
                let (new_target, _) = route.convert(inbound)?;
                let orig = pending.converted_target_amount.0;
                if orig > 0 {
                    let diff = new_target.0.abs_diff(orig);
                    slippage_bps = diff
                        .checked_mul(10_000)
                        .ok_or(PaySwitchError::Overflow)?
                        / orig;
                    if slippage_bps > max_slippage_bps {
                        return Err(PaySwitchError::QuoteSlippageExceeded {
                            expected: orig,
                            actual: new_target.0,
                            max_slippage_bps,
                        });
                    }
                }
                effective_target = new_target;
                pending.converted_target_amount = new_target;
                pending.rate_numerator = route.rate_numerator;
                pending.rate_denominator = route.rate_denominator;
                requoted = true;
            }
        }

        let transfer = self.commit_fx_legs(pending, platform_fee_id)?;
        pending.captured = true;
        Ok(FxCaptureResult {
            transfer,
            effective_target_amount: effective_target,
            requoted,
            slippage_bps,
        })
    }

    fn commit_fx_legs(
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

    /// Voids a pending FX settlement hold.
    pub fn reverse_cross_border_settlement(
        &self,
        hold_transfer_id: Uuid,
    ) -> Result<Transfer, PaySwitchError> {
        self.ledger.void_hold(hold_transfer_id)
    }

    /// Partial refund with proportional fee reversal and optional rounding-dust account.
    pub fn partial_refund_cross_border_settlement(
        &self,
        settled: &mut PendingFxSettlement,
        refund_net_source: Amount,
        platform_fee_id: Option<Uuid>,
        rounding_account_id: Option<Uuid>,
    ) -> Result<PartialFxRefundResult, PaySwitchError> {
        if refund_net_source.0 == 0 {
            return Err(PaySwitchError::InvalidAmount);
        }
        let net_total = if settled.net_source_amount.0 > 0 {
            settled.net_source_amount.0
        } else {
            self.ledger
                .get_transfer(settled.hold_transfer_id)
                .map(|t| t.amount.0)
                .unwrap_or(0)
        };
        let remaining_net = net_total.saturating_sub(settled.refunded_net_source.0);
        if refund_net_source.0 > remaining_net {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "refund_net_source {} exceeds remaining refundable {}",
                refund_net_source.0, remaining_net
            )));
        }

        // Principal refund leg: merchant -> inbound_nostro
        let refund_transfer = self.ledger.execute_transfer(
            settled.merchant_account_id,
            settled.inbound_nostro_id,
            refund_net_source,
            settled.source_currency,
        )?;

        // Proportional fee reversal + explicit rounding dust accounting
        let mut fee_refund = Amount(0);
        let mut fee_refund_transfer = None;
        let mut rounding_dust = Amount(0);
        let mut dust_transfer = None;

        if settled.fee_amount.0 > 0 && net_total > 0 {
            let fee_acc = platform_fee_id.ok_or_else(|| {
                PaySwitchError::InvalidRailRequest(
                    "platform_fee_id is required to reverse proportional fee".into(),
                )
            })?;
            let remaining_fee = settled
                .fee_amount
                .0
                .saturating_sub(settled.refunded_fee.0);
            let num = refund_net_source
                .0
                .checked_mul(settled.fee_amount.0)
                .ok_or(PaySwitchError::Overflow)?;
            let raw_fee_refund = (num / net_total).min(remaining_fee);
            let rem = num % net_total;
            fee_refund = Amount(raw_fee_refund);

            if raw_fee_refund > 0 {
                fee_refund_transfer = Some(self.ledger.execute_transfer(
                    fee_acc,
                    settled.inbound_nostro_id,
                    fee_refund,
                    settled.source_currency,
                )?);
            }
            if rem > 0 {
                // 1 atomic unit of minor-unit rounding residue booked explicitly to rounding_account_id
                rounding_dust = Amount(1);
                if let Some(round_acc) = rounding_account_id {
                    if round_acc != fee_acc {
                        dust_transfer = Some(self.ledger.execute_transfer(
                            fee_acc,
                            round_acc,
                            rounding_dust,
                            settled.source_currency,
                        )?);
                    }
                }
            }
        }

        let target_refund_amount = if settled.rate_denominator > 0 && settled.rate_numerator > 0 {
            Amount(
                refund_net_source
                    .0
                    .checked_mul(settled.rate_numerator)
                    .ok_or(PaySwitchError::Overflow)?
                    / settled.rate_denominator,
            )
        } else {
            Amount(0)
        };

        settled.refunded_net_source.0 += refund_net_source.0;
        settled.refunded_fee.0 += fee_refund.0;
        settled.rounding_dust.0 += rounding_dust.0;

        Ok(PartialFxRefundResult {
            refund_transfer,
            fee_refund,
            fee_refund_transfer,
            rounding_dust,
            dust_transfer,
            target_refund_amount,
        })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FxCaptureResult {
    pub transfer: Transfer,
    pub effective_target_amount: Amount,
    pub requoted: bool,
    pub slippage_bps: u128,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PartialFxRefundResult {
    pub refund_transfer: Transfer,
    pub fee_refund: Amount,
    pub fee_refund_transfer: Option<Transfer>,
    pub rounding_dust: Amount,
    pub dust_transfer: Option<Transfer>,
    pub target_refund_amount: Amount,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingFxSettlement {
    pub hold_transfer_id: Uuid,
    pub inbound_nostro_id: Uuid,
    pub merchant_account_id: Uuid,
    #[serde(default = "default_zero_amount")]
    pub inbound_amount: Amount,
    #[serde(default = "default_zero_amount")]
    pub net_source_amount: Amount,
    pub fee_amount: Amount,
    pub converted_target_amount: Amount,
    pub source_currency: Currency,
    pub target_currency: Currency,
    #[serde(default)]
    pub rate_numerator: u128,
    #[serde(default)]
    pub rate_denominator: u128,
    #[serde(default)]
    pub fee_bps: u128,
    #[serde(default)]
    pub quote_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub captured: bool,
    #[serde(default = "default_zero_amount")]
    pub refunded_net_source: Amount,
    #[serde(default = "default_zero_amount")]
    pub refunded_fee: Amount,
    #[serde(default = "default_zero_amount")]
    pub rounding_dust: Amount,
}

fn default_zero_amount() -> Amount {
    Amount(0)
}
