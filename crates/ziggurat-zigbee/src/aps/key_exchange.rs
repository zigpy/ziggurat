//! The trust center link key exchange of a node that joined (BDB 9.3).
//!
//! The node replaces the link key it joined with by a unique one from the trust
//! center. A trust center asks a joiner that does not finish this in time to leave
//! (BDB 5.4.4).

use alloc::collections::VecDeque;
use core::time::Duration;

use ziggurat_ieee_802154::types::{Eui64, Key};

use crate::Instant;
use crate::aps::frame::{
    APS_STATUS_SUCCESS, ApsConfirmKeyCommandFrame, ApsStandardKeyType,
    ApsTrustCenterLinkKeyDescriptor,
};
use crate::aps::security::{AppliedKey, ApsSecurity};
use crate::crypto::verify_key_hash;
use crate::zdp::NodeDescRsp;

/// The last stack compliance revision without symmetric key exchange (BDB 9.3 step 7).
const LAST_REVISION_WITHOUT_KEY_EXCHANGE: u8 = 20;

/// How long each request waits for its reply before it is sent again. None of these
/// requests or replies is acknowledged, so one lost frame would otherwise fail the
/// exchange.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// How many times a step's request is sent again before the exchange fails, as in
/// Z-Stack.
const MAX_RESENDS: u8 = 3;

#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchangeError {
    #[error("the trust center sent no node descriptor")]
    NoNodeDescriptor,
    #[error("the trust center sent no link key")]
    NoLinkKey,
    #[error("the trust center sent the link key we already hold")]
    InvalidLinkKey,
    #[error("the trust center did not confirm the new link key")]
    Unverified,
}

/// A decision for the driver to execute, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Unicast a Node_Desc_req for the trust center to the trust center.
    SendNodeDescReq { tsn: u8 },
    /// Send a Request-Key for a trust center link key, secured with the link key we
    /// share with the trust center.
    SendRequestKey,
    /// Send a Verify-Key carrying this hash, secured at the NWK layer only.
    SendVerifyKey { hash: Key },
    /// The exchange is over. On success, the key to store: `None` when the node keeps
    /// the key it joined with. No actions follow.
    Done(Result<Option<Key>, KeyExchangeError>),
}

#[derive(Debug)]
enum State {
    NodeDescriptor { tsn: u8 },
    TransportKey,
    ConfirmKey { key: Key },
    Done,
}

/// BDB 9.3 steps 2 to 9, after the Device_annce that starting the network sent (step
/// 1). CBKE (steps 3 and 4) is not supported.
///
/// Unlike BDB, which waits once for each reply, a request without a reply is sent
/// again.
#[derive(Debug)]
pub struct TrustCenterKeyExchange {
    trust_center: Eui64,
    local_eui64: Eui64,
    state: State,
    deadline: Instant,
    resends: u8,
    actions: VecDeque<Action>,
}

impl TrustCenterKeyExchange {
    /// `tsn` numbers the Node_Desc_req.
    pub fn new(trust_center: Eui64, local_eui64: Eui64, tsn: u8, now: Instant) -> Self {
        let mut exchange = Self {
            trust_center,
            local_eui64,
            state: State::Done,
            deadline: now,
            resends: 0,
            actions: VecDeque::new(),
        };

        exchange.start_step(now, State::NodeDescriptor { tsn });
        exchange
    }

    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    pub const fn next_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Done => None,
            _ => Some(self.deadline),
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        // A reply can finish the exchange while the driver waits for the old deadline
        if matches!(self.state, State::Done) || now < self.deadline {
            return;
        }

        if self.resends < MAX_RESENDS {
            self.resends += 1;
            tracing::info!("No reply from the trust center, resend {}", self.resends);
            self.deadline = now + ATTEMPT_TIMEOUT;
            self.send_request();
            return;
        }

        let error = match self.state {
            State::NodeDescriptor { .. } => KeyExchangeError::NoNodeDescriptor,
            State::TransportKey => KeyExchangeError::NoLinkKey,
            State::ConfirmKey { .. } => KeyExchangeError::Unverified,
            State::Done => unreachable!("a finished exchange has no deadline"),
        };
        self.finish(Err(error));
    }

    /// Steps 5 to 7: a Node_Desc_rsp from the trust center. A trust center of revision
    /// 20 or earlier keeps the key we joined with.
    pub fn handle_node_desc_rsp(&mut self, now: Instant, tsn: u8, response: &NodeDescRsp) {
        let State::NodeDescriptor { tsn: expected } = self.state else {
            return;
        };
        let Some(descriptor) = &response.node_descriptor else {
            return;
        };
        if tsn != expected {
            return;
        }

        let revision = descriptor.server_mask.stack_compliance_revision;
        if revision <= LAST_REVISION_WITHOUT_KEY_EXCHANGE {
            tracing::info!("Trust center revision {revision} keeps our link key");
            self.finish(Ok(None));
            return;
        }

        // Step 8 is the symmetric key exchange of BDB 9.2. Its step 1: request a key
        self.start_step(now, State::TransportKey);
    }

    /// BDB 9.2 steps 2 and 3: a Transport-Key carrying a trust center link key, from
    /// `source` and secured with `applied_key`. A new key from the trust center, for
    /// us, is installed unverified.
    pub fn handle_transport_key(
        &mut self,
        now: Instant,
        source: Option<Eui64>,
        applied_key: Option<AppliedKey>,
        descriptor: &ApsTrustCenterLinkKeyDescriptor,
        aps_security: &mut ApsSecurity,
    ) {
        if !matches!(self.state, State::TransportKey)
            || source != Some(self.trust_center)
            || descriptor.source_address != self.trust_center
            || descriptor.destination_address != self.local_eui64
            || !applied_key.is_some_and(AppliedKey::is_link_key)
        {
            tracing::warn!("Ignoring a trust center link key from {source:?}");
            return;
        }

        // A joiner without a unique key holds the trust center link key it joined with
        let key = descriptor.key.clone();
        let (current, _) = aps_security.link_key(self.trust_center, |aps_security| {
            (aps_security.global_link_key().clone(), AppliedKey::Global)
        });
        if current == key {
            self.finish(Err(KeyExchangeError::InvalidLinkKey));
            return;
        }
        aps_security.install_trust_center_link_key(self.trust_center, key.clone());

        // Step 4: prove that we hold it. The trust center confirms under the new key.
        self.start_step(now, State::ConfirmKey { key });
    }

    /// BDB 9.2 step 5: a Confirm-Key from `source`, secured with `applied_key`.
    pub fn handle_confirm_key(
        &mut self,
        source: Option<Eui64>,
        applied_key: Option<AppliedKey>,
        confirm: &ApsConfirmKeyCommandFrame,
        aps_security: &mut ApsSecurity,
    ) {
        let State::ConfirmKey { key } = &self.state else {
            return;
        };
        if source != Some(self.trust_center)
            || confirm.standard_key_type != ApsStandardKeyType::TrustCenterLinkKey
            || confirm.destination_address != self.local_eui64
            || applied_key != Some(AppliedKey::Device)
        {
            tracing::warn!("Ignoring a confirm key from {source:?}: {confirm:?}");
            return;
        }

        if confirm.status != APS_STATUS_SUCCESS {
            self.finish(Err(KeyExchangeError::Unverified));
            return;
        }

        let key = key.clone();
        aps_security.trust_center_link_key_confirmed(self.trust_center);
        tracing::info!("The trust center confirmed our unique link key");
        self.finish(Ok(Some(key)));
    }

    fn start_step(&mut self, now: Instant, state: State) {
        self.state = state;
        self.deadline = now + ATTEMPT_TIMEOUT;
        self.resends = 0;
        self.send_request();
    }

    /// Send the request that the current step waits on a reply to.
    fn send_request(&mut self) {
        let action = match &self.state {
            State::NodeDescriptor { tsn } => Action::SendNodeDescReq { tsn: *tsn },
            State::TransportKey => Action::SendRequestKey,
            State::ConfirmKey { key } => Action::SendVerifyKey {
                hash: Key(verify_key_hash(key)),
            },
            State::Done => unreachable!("a finished exchange sends nothing"),
        };
        self.actions.push_back(action);
    }

    fn finish(&mut self, result: Result<Option<Key>, KeyExchangeError>) {
        self.state = State::Done;
        self.actions.push_back(Action::Done(result));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nwk::commands::{
        NwkRejoinCapabilityInformation, NwkRejoinCapabilityInformationDeviceType,
        NwkRejoinCapabilityInformationPowerSource,
    };
    use crate::zdp::{FREQUENCY_BAND_2400_MHZ, LogicalType, NodeDescriptor, ServerMask, ZdpStatus};

    /// A Node_Desc_rsp from a coordinator trust center of `stack_compliance_revision`.
    fn node_desc_rsp(stack_compliance_revision: u8) -> NodeDescRsp {
        NodeDescRsp {
            status: ZdpStatus::Success,
            nwk_addr_of_interest: ziggurat_ieee_802154::types::Nwk(0x0000),
            node_descriptor: Some(NodeDescriptor {
                logical_type: LogicalType::Coordinator,
                complex_descriptor_available: false,
                user_descriptor_available: false,
                aps_flags: 0,
                frequency_band: FREQUENCY_BAND_2400_MHZ,
                mac_capability_flags: NwkRejoinCapabilityInformation {
                    alternate_pan_coordinator: false,
                    device_type: NwkRejoinCapabilityInformationDeviceType::Router,
                    power_source: NwkRejoinCapabilityInformationPowerSource::MainsPowered,
                    receiver_on_when_idle: true,
                    reserved1: 0,
                    reserved2: 0,
                    security_capability: false,
                    allocate_address: true,
                },
                manufacturer_code: 0x0000,
                maximum_buffer_size: 82,
                maximum_incoming_transfer_size: 128,
                server_mask: ServerMask {
                    primary_trust_center: true,
                    backup_trust_center: false,
                    network_manager: true,
                    stack_compliance_revision,
                },
                maximum_outgoing_transfer_size: 128,
                descriptor_capability_field: 0,
            }),
        }
    }

    #[test]
    fn timeout_after_a_reply_finished_the_exchange() {
        let start = Instant::from_micros(0);
        let mut exchange = TrustCenterKeyExchange::new(Eui64([1; 8]), Eui64([2; 8]), 1, start);
        assert_eq!(
            exchange.poll_action(),
            Some(Action::SendNodeDescReq { tsn: 1 })
        );

        exchange.handle_node_desc_rsp(start, 1, &node_desc_rsp(LAST_REVISION_WITHOUT_KEY_EXCHANGE));
        assert_eq!(exchange.poll_action(), Some(Action::Done(Ok(None))));

        // The driver still wakes at the deadline it was waiting for
        exchange.handle_timeout(start + ATTEMPT_TIMEOUT);
        assert_eq!(exchange.poll_action(), None);
    }
}
