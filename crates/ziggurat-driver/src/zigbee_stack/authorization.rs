//! The parent's part in authorizing the devices that join through it (spec 4.6.3.2.1).
//!
//! Who decides comes from `apsTrustCenterAddress`. When we are the trust center, the
//! parent's Update-Device is delivered locally. When another node is, it goes to that
//! node over the air, and the parent relays the network key it tunnels back.

use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsTunnelCommandFrame, ApsUpdateDeviceCommandFrame,
    ApsUpdateDeviceStatus,
};
use ziggurat_zigbee::constants::NO_TRUST_CENTER;
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkSecurityHeaderKeyId};

use super::key_exchange::{TRUST_CENTER_NWK, aps_command_control};
use super::{Confirm, NwkSecurityMode, SendMode, TxPolicy, Unicast, ZigbeeCore, ZigbeeStack};
use crate::runtime::Runtime;

/// Who authorizes the devices that join through us, from `apsTrustCenterAddress`.
#[derive(Debug, Clone, Copy)]
pub(super) enum Authorization {
    /// We are the trust center: the Update-Device is delivered locally.
    Local,
    /// Another node is: the Update-Device goes to it over the air.
    Remote(Eui64),
    /// A distributed network has no trust center: we send the network key ourselves.
    Distributed,
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    pub(super) fn authorization(&self) -> Authorization {
        let core = self.core();
        match core.aib.trust_center_address {
            _ if core.trust_center.is_some() => Authorization::Local,
            NO_TRUST_CENTER => Authorization::Distributed,
            trust_center => Authorization::Remote(trust_center),
        }
    }

    /// Report a device that joined, rejoined or left through us to a remote trust
    /// center. Under the well-known key it goes twice, APS-encrypted and not, because
    /// older trust centers accept only one of the two. Under a unique key it goes once,
    /// encrypted.
    pub(super) fn send_update_device(
        &self,
        trust_center: Eui64,
        device_short_address: Nwk,
        device_address: Eui64,
        status: ApsUpdateDeviceStatus,
    ) {
        // A trust center that reattaches through us is not reported to itself
        if device_short_address == TRUST_CENTER_NWK || device_address == trust_center {
            return;
        }

        let update = |security| ApsCommandFrame {
            frame_control: aps_command_control(security),
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::UpdateDevice(ApsUpdateDeviceCommandFrame {
                device_address,
                device_short_address,
                status,
            }),
        };
        let encrypted_update = update(true);

        let mut guard = self.core();
        let core = &mut *guard;
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), trust_center);
        let encrypted = core
            .aib
            .aps_security
            .encrypt_command(
                trust_center,
                NwkSecurityHeaderKeyId::DataKey,
                &encrypted_update,
                unkeyed,
            )
            .to_bytes();
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), trust_center);
        let unique_key = core
            .aib
            .aps_security
            .stored_link_key(trust_center, unkeyed)
            .is_some();
        drop(guard);
        self.reserve_aps_frame_counters();

        let mut payloads = alloc::vec![encrypted];
        if !unique_key {
            payloads.push(update(false).to_bytes());
        }

        for payload in payloads {
            if let Err(err) = self.send_secured_aps_payload(TRUST_CENTER_NWK, payload) {
                tracing::warn!("Failed to send update-device for {device_address:?}: {err}");
            }
        }
    }

    /// A remote trust center tunnels the network key for a child that joined through us.
    /// It is relayed, unsecured at the NWK layer, while the child is still
    /// unauthenticated, and the join is announced once it is relayed.
    pub(super) fn handle_tunnel(
        &self,
        nwk_frame: &NwkFrame,
        tunnel: &ApsTunnelCommandFrame,
        aps_secured: bool,
    ) {
        let source = nwk_frame.nwk_header.source;
        // Tunnel commands are never APS-secured (spec 4.4.1.3)
        if !matches!(self.authorization(), Authorization::Remote(_))
            || source != TRUST_CENTER_NWK
            || aps_secured
        {
            tracing::warn!("Ignoring a tunnel command from {source:?}");
            return;
        }

        let eui64 = tunnel.destination_address;
        let Some(child) = self.core().nib.neighbors.unauthenticated_child_nwk(eui64) else {
            tracing::warn!("Ignoring a tunnel command for {eui64:?}: not a joining child");
            return;
        };

        let network_address = self.core().nib.network_address;
        let frame = self
            .nwk_data_frame(network_address, child, tunnel.tunneled_frame.clone())
            .unsecured();
        let sent = self.send_unicast(Unicast {
            frame,
            security: NwkSecurityMode::Unsecured,
            mode: SendMode::Direct,
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        });
        let handle = match sent {
            Ok(handle) => handle,
            Err(err) => {
                tracing::warn!("Failed to relay the network key to {eui64:?}: {err}");
                return;
            }
        };

        let stack = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");
        self.push_tasklet(async move {
            if let Err(err) = handle.delivered().await {
                tracing::warn!("Relayed network key to {eui64:?} was not delivered ({err})");
                return;
            }
            stack.announce_join(child, eui64);
        });
    }
}
