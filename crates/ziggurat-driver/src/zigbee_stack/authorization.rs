//! The parent's part in authorizing the devices that join through it (spec 4.6.3.2.1).
//!
//! Who decides comes from `apsTrustCenterAddress`. When we are the trust center, the
//! parent's Update-Device is delivered locally. When another node is, it goes to that
//! node over the air, and the parent relays the network key it tunnels back. That node
//! can also have us remove a child (spec 4.6.3.6.2).

use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::{RadioPhy, SecondaryPhy};
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsRemoveDeviceCommandFrame, ApsTunnelCommandFrame,
    ApsUpdateDeviceCommandFrame, ApsUpdateDeviceStatus,
};
use ziggurat_zigbee::aps::security::AppliedKey;
use ziggurat_zigbee::nwk::commands::{NwkCommand, NwkLeaveCommand};
use ziggurat_zigbee::nwk::frame::{NwkFrame, NwkSecurityHeaderKeyId};
use ziggurat_zigbee::nwk::unauthenticated_children::NeighborEntry;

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

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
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

    /// A remote trust center tunnels the network key for a device attaching through us.
    /// It is relayed unsecured at the NWK layer: the device has no network key yet.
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
        let child = {
            let core = self.core();
            core.nib
                .unauthenticated_children
                .address(eui64, &core.nib.neighbors)
        };
        let Some(child) = child else {
            tracing::warn!("Ignoring a tunnel command for {eui64:?}: not a joining child");
            return;
        };

        // Spec 3.6.1.4.1.1: the child's authorization goes on
        let now = self.core_now();
        self.core()
            .nib
            .unauthenticated_children
            .reset_security_timer(eui64, now);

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
        if let Err(err) = sent {
            tracing::warn!("Failed to relay the network key to {eui64:?}: {err}");
        }
    }

    /// Spec 4.6.3.6.2: the trust center asks us to remove one of our children, or
    /// ourselves. Spec Table 4-6: the command must be APS-encrypted with the trust
    /// center's link key. Ours is always a verified unique key, since we leave when the
    /// key exchange fails, so the well-known key is refused too.
    pub(super) fn handle_remove_device(
        &self,
        source: Nwk,
        remove: &ApsRemoveDeviceCommandFrame,
        aps_source_ieee: Option<Eui64>,
        applied_key: Option<AppliedKey>,
    ) {
        let from_trust_center = match self.authorization() {
            Authorization::Remote(trust_center) => {
                aps_source_ieee == Some(trust_center) && applied_key == Some(AppliedKey::Device)
            }
            Authorization::Local => false,
        };
        if !from_trust_center {
            tracing::warn!(
                "Ignoring a remove device from {source:?}: not secured by the trust center"
            );
            return;
        }

        let target = remove.target_address;
        if target == self.state.ieee_address {
            tracing::info!("The trust center removes us from the network");
            self.leave_on_request(false, false, None);
            return;
        }
        // A new device still attaching has no network key to read a leave with. A
        // device already in the neighbor table is removed like any child.
        let unauthenticated = self.core().nib.unauthenticated_children.remove(target);
        if let Some(NeighborEntry::New(child)) = unauthenticated.map(|attached| attached.entry) {
            tracing::info!("The trust center refuses the joining device {target:?}");
            self.drop_indirect_transactions(Some(target), child.network_address);
            return;
        }
        if self.core().nib.neighbors.child(target).is_none() {
            tracing::warn!("Ignoring a remove device for {target:?}: not our child");
            return;
        }

        tracing::info!("The trust center removes our child {target:?}");
        self.remove_child(target);
    }

    /// Spec 3.6.1.11.2: remove a child from the network for good. It is asked to leave,
    /// and forgotten once the request is out.
    pub(super) fn remove_child(&self, eui64: Eui64) {
        let Some(nwk) = self
            .core()
            .nib
            .neighbors
            .child(eui64)
            .map(|entry| entry.network_address)
        else {
            return;
        };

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
