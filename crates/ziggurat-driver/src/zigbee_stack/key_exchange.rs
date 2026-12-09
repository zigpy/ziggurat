//! Runs the trust center link key exchange ([`TrustCenterKeyExchange`]): sends what it
//! decides, and feeds it the trust center's replies and the time.

use thiserror::Error;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_phy::{RadioPhy, SecondaryPhy};
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsConfirmKeyCommandFrame, ApsDeliveryMode,
    ApsFrameControl, ApsFrameType, ApsRequestKeyCommandFrame, ApsRequestKeyType,
    ApsStandardKeyType, ApsTransportKeyCommandFrame, ApsTransportKeyDescriptor,
    ApsVerifyKeyCommandFrame,
};
use ziggurat_zigbee::aps::key_exchange::{Action, TrustCenterKeyExchange};
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::nwk::frame::NwkSecurityHeaderKeyId;
use ziggurat_zigbee::zdp::{NodeDescReq, NodeDescRsp, ZdpCommand};

use super::{EnqueueError, Persisted, ShutDown, ZigbeeCore, ZigbeeStack};
use crate::runtime::Runtime;

pub use ziggurat_zigbee::aps::key_exchange::KeyExchangeError as KeyExchangeFailure;

/// The trust center of a centralized network is its coordinator.
pub(super) const TRUST_CENTER_NWK: Nwk = Nwk(0x0000);

#[derive(Error, Debug)]
pub enum KeyExchangeError {
    #[error(transparent)]
    Failed(#[from] KeyExchangeFailure),
    #[error(transparent)]
    Send(#[from] EnqueueError),
    #[error(transparent)]
    ShutDown(#[from] ShutDown),
}

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Exchange the link key we joined with for a unique one from `trust_center`, and
    /// store it.
    pub async fn exchange_trust_center_link_key(
        &self,
        trust_center: Eui64,
    ) -> Result<(), KeyExchangeError> {
        let tsn = self.next_aps_counter();
        let now = self.core_now();
        self.core().aib.key_exchange = Some(TrustCenterKeyExchange::new(
            trust_center,
            self.state.ieee_address,
            tsn,
            now,
        ));

        let result = self.run_key_exchange(trust_center).await;
        self.core().aib.key_exchange = None;

        if let Some(key) = result? {
            let rx_counter = self
                .core()
                .aib
                .aps_security
                .incoming_frame_counter(trust_center)
                .unwrap_or(0);
            self.persist(Persisted::LinkKey {
                ieee: trust_center,
                key,
                rx_counter,
            })
            .stored()
            .await?;
        }

        Ok(())
    }

    /// Execute the exchange's actions until it is done, waking for replies and its
    /// deadline.
    #[allow(clippy::significant_drop_tightening)] // the exchange is used under the core lock
    async fn run_key_exchange(&self, trust_center: Eui64) -> Result<Option<Key>, KeyExchangeError> {
        loop {
            let (action, deadline) = {
                let mut core = self.core();
                let exchange = core.aib.key_exchange.as_mut().expect("the exchange runs");
                (exchange.poll_action(), exchange.next_timeout())
            };

            match action {
                Some(Action::SendNodeDescReq { tsn }) => {
                    self.send_zdp_unicast(
                        TRUST_CENTER_NWK,
                        tsn,
                        NodeDescReq {
                            nwk_addr_of_interest: TRUST_CENTER_NWK,
                        },
                        None,
                    )?;
                }
                Some(Action::SendRequestKey) => self.send_request_key(trust_center)?,
                Some(Action::SendVerifyKey { hash }) => self.send_verify_key(hash)?,
                Some(Action::Done(result)) => return Ok(result?),
                None => {
                    let deadline = deadline.expect("an unfinished exchange has a deadline");
                    let _ = self
                        .timeout_at_core(deadline, self.key_exchange_wake.notified())
                        .await;
                    let now = self.core_now();
                    if let Some(exchange) = self.core().aib.key_exchange.as_mut() {
                        exchange.handle_timeout(now);
                    }
                }
            }
        }
    }

    /// BDB 9.2 step 1: request a unique key, under the key we joined with.
    fn send_request_key(&self, trust_center: Eui64) -> Result<(), EnqueueError> {
        let request = ApsCommandFrame {
            frame_control: aps_command_control(true),
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::RequestKey(ApsRequestKeyCommandFrame {
                key_type: ApsRequestKeyType::TrustCenterLinkKey,
                partner_address: None,
            }),
        };
        let mut guard = self.core();
        let core = &mut *guard;
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), trust_center);
        let encrypted = core.aib.aps_security.encrypt_command(
            trust_center,
            NwkSecurityHeaderKeyId::DataKey,
            &request,
            unkeyed,
        );
        drop(guard);
        self.reserve_aps_frame_counters();
        self.send_secured_aps_payload(TRUST_CENTER_NWK, encrypted.to_bytes())?;
        Ok(())
    }

    /// BDB 9.2 step 4. Verify-Key is secured at the NWK layer only.
    fn send_verify_key(&self, hash: Key) -> Result<(), EnqueueError> {
        let verify = ApsCommandFrame {
            frame_control: aps_command_control(false),
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::VerifyKey(ApsVerifyKeyCommandFrame {
                standard_key_type: ApsStandardKeyType::TrustCenterLinkKey,
                source_address: self.state.ieee_address,
                initiator_verify_key_hash: hash,
            }),
        };
        self.send_secured_aps_payload(TRUST_CENTER_NWK, verify.to_bytes())?;
        Ok(())
    }

    /// A Transport-Key carrying a trust center link key.
    #[allow(clippy::significant_drop_tightening)] // the exchange is used under the core lock
    pub(super) fn handle_trust_center_link_key(
        &self,
        transport_key: &ApsTransportKeyCommandFrame,
        aps_source_ieee: Option<Eui64>,
        applied_key: Option<AppliedKey>,
    ) {
        let ApsTransportKeyDescriptor::TrustCenterLinkKey(descriptor) =
            &transport_key.key_descriptor
        else {
            return;
        };

        let now = self.core_now();
        {
            let mut core = self.core();
            let aib = &mut core.aib;
            let Some(exchange) = aib.key_exchange.as_mut() else {
                tracing::warn!("Ignoring a trust center link key from {aps_source_ieee:?}");
                return;
            };
            exchange.handle_transport_key(
                now,
                aps_source_ieee,
                applied_key,
                descriptor,
                &mut aib.aps_security,
            );
        }
        self.key_exchange_wake.notify_one();
    }

    /// A Confirm-Key for a trust center link key.
    #[allow(clippy::significant_drop_tightening)] // the exchange is used under the core lock
    pub(super) fn handle_confirm_key(
        &self,
        confirm: &ApsConfirmKeyCommandFrame,
        aps_source_ieee: Option<Eui64>,
        applied_key: Option<AppliedKey>,
    ) {
        {
            let mut core = self.core();
            let aib = &mut core.aib;
            let Some(exchange) = aib.key_exchange.as_mut() else {
                tracing::warn!("Ignoring a confirm key from {aps_source_ieee:?}: {confirm:?}");
                return;
            };
            exchange.handle_confirm_key(
                aps_source_ieee,
                applied_key,
                confirm,
                &mut aib.aps_security,
            );
        }
        self.key_exchange_wake.notify_one();
    }

    /// A Node_Desc_rsp from the trust center.
    #[allow(clippy::significant_drop_tightening)] // the exchange is used under the core lock
    pub(super) fn handle_trust_center_node_desc_rsp(&self, asdu: &[u8]) {
        let Ok((tsn, response)) = NodeDescRsp::deserialize(asdu) else {
            return;
        };

        let now = self.core_now();
        {
            let mut core = self.core();
            let Some(exchange) = core.aib.key_exchange.as_mut() else {
                return;
            };
            exchange.handle_node_desc_rsp(now, tsn, &response);
        }
        self.key_exchange_wake.notify_one();
    }
}

/// The frame control of a unicast APS command.
pub(super) const fn aps_command_control(security: bool) -> ApsFrameControl {
    ApsFrameControl {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        reserved1: 0b0,
        security,
        ack_request: false,
        extended_header: false,
    }
}
