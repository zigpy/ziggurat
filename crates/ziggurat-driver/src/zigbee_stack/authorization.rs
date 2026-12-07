//! The parent's part in authorizing the devices that join through it (spec 4.6.3.2.1).
//!
//! Who decides comes from `apsTrustCenterAddress`. When we are the trust center, the
//! parent's Update-Device is delivered locally. When another node is, it goes to that
//! node over the air, and the parent relays the network key it tunnels back. That node
//! can also have us remove a child (spec 4.6.3.6.2).

use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::RadioPhy;
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsRemoveDeviceCommandFrame, ApsTunnelCommandFrame,
    ApsUpdateDeviceCommandFrame, ApsUpdateDeviceStatus,
};
use ziggurat_zigbee::constants::APS_SECURITY_TIMEOUT;
use ziggurat_zigbee::nwk::commands::{NwkCommand, NwkLeaveCommand};
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkSecurityHeaderKeyId};
use ziggurat_zigbee::nwk::neighbors::Relationship;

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
}

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    pub(super) fn authorization(&self) -> Authorization {
        let core = self.core();
        if core.trust_center.is_some() {
            Authorization::Local
        } else {
            Authorization::Remote(core.aib.trust_center_address)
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

    /// Spec 4.6.3.2.1: report a child without the network key to a remote trust center,
    /// and remove the child unless the trust center authorizes it in time.
    pub(super) fn report_unauthenticated_child(
        &self,
        trust_center: Eui64,
        nwk: Nwk,
        eui64: Eui64,
        status: ApsUpdateDeviceStatus,
    ) {
        self.send_update_device(trust_center, nwk, eui64, status);

        let attached_at = self
            .core()
            .nib
            .neighbors
            .child(eui64)
            .and_then(|entry| entry.attached_at);
        let stack = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");
        // The trust center sends the key through us, and the child's first NWK-secured
        // frame authenticates it. A trust center may refuse a child by sending nothing
        // (spec 4.6.3.2.2). The wait is twice the child's own, so a key that comes at
        // the end of that still leaves the child time to send a frame.
        self.push_tasklet(async move {
            R::sleep(APS_SECURITY_TIMEOUT * 2).await;

            // A later attachment of the same device has a timer of its own
            let unauthorized = stack
                .core()
                .nib
                .neighbors
                .child(eui64)
                .is_some_and(|entry| {
                    entry.relationship == Relationship::UnauthenticatedChild
                        && entry.attached_at == attached_at
                });
            if unauthorized {
                tracing::warn!("The trust center did not authorize our child {eui64:?}");
                stack.remove_child(eui64);
            }
        });
    }

    /// Spec 4.6.3.6.2: the trust center asks us to remove one of our children, or
    /// ourselves. A command secured with the network key only comes from the trust
    /// center's network address.
    pub(super) fn handle_remove_device(
        &self,
        source: Nwk,
        remove: &ApsRemoveDeviceCommandFrame,
        aps_source_ieee: Option<Eui64>,
    ) {
        let from_trust_center = match self.authorization() {
            Authorization::Remote(trust_center) => {
                aps_source_ieee.map_or(source == TRUST_CENTER_NWK, |ieee| ieee == trust_center)
            }
            Authorization::Local => false,
        };
        if !from_trust_center {
            tracing::warn!("Ignoring a remove device from {source:?}: not the trust center");
            return;
        }

        let target = remove.target_address;
        if target == self.state.ieee_address {
            tracing::info!("The trust center removes us from the network");
            self.leave_on_request(false, false, None);
            return;
        }
        if self.core().nib.neighbors.child(target).is_none() {
            tracing::warn!("Ignoring a remove device for {target:?}: not our child");
            return;
        }

        tracing::info!("The trust center removes our child {target:?}");
        self.remove_child(target);
    }

    /// Spec 3.6.1.11.2: remove a child from the network for good. An authenticated
    /// child is asked to leave, and forgotten once the request is out. An
    /// unauthenticated child has no network key to read the request with, so it is
    /// forgotten at once.
    pub(super) fn remove_child(&self, eui64: Eui64) {
        let Some((nwk, relationship)) = self
            .core()
            .nib
            .neighbors
            .child(eui64)
            .map(|entry| (entry.network_address, entry.relationship))
        else {
            return;
        };

        if relationship == Relationship::UnauthenticatedChild {
            self.forget_child(eui64, nwk);
            return;
        }

        let network_address = self.core().nib.network_address;
        let frame = self
            .nwk_command_frame(
                network_address,
                nwk,
                NwkCommand::Leave(NwkLeaveCommand {
                    rejoin: false,
                    request: true,
                    remove_children: false,
                }),
            )
            .with_radius(1);
        let sent = self.send_unicast(Unicast {
            frame,
            security: NwkSecurityMode::NetworkKey,
            mode: SendMode::Direct,
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        });

        let stack = self
            .self_weak
            .upgrade()
            .expect("Unable to upgrade self reference");
        self.push_tasklet(async move {
            match sent {
                Ok(handle) => {
                    if let Err(err) = handle.handed_off().await {
                        tracing::warn!("Our child {eui64:?} did not take the leave: {err}");
                    }
                }
                Err(err) => tracing::warn!("Failed to ask our child {eui64:?} to leave: {err}"),
            }
            stack.forget_child(eui64, nwk);
        });
    }

    /// Drop a removed child: its entry, the frames waiting for it, and its routes. The
    /// address map entry stays, as for a child that left on its own.
    fn forget_child(&self, eui64: Eui64, nwk: Nwk) {
        self.core().nib.neighbors.take_child(eui64);
        self.drop_indirect_transactions(Some(eui64), nwk);
        self.forget_nwk_state(nwk);
    }
}
