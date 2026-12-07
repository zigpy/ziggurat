//! The trust center's APS command handlers. Each returns the actions its decision
//! causes, for the caller to carry out in order.

use alloc::vec::Vec;

use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_zigbee::Instant;
use ziggurat_zigbee::aps::frame::{
    APS_STATUS_SECURITY_FAIL, ApsRequestKeyCommandFrame, ApsRequestKeyType, ApsStandardKeyType,
    ApsUpdateDeviceCommandFrame, ApsUpdateDeviceStatus, ApsVerifyKeyCommandFrame,
};
use ziggurat_zigbee::aps::security::{AppliedKey, ApsSecurity};
use ziggurat_zigbee::constants::Tunables;
use ziggurat_zigbee::nwk::addresses::AddressMap;

use crate::{JoinKind, TrustCenter};

/// Who sent an Update-Device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateDeviceSender {
    /// Our own parent half, about our own child, delivered locally. `nwk` is our
    /// network address.
    Us { nwk: Nwk },
    /// A router, over the air. `ieee` is its EUI64 from the NWK header, if present.
    Router {
        nwk: Nwk,
        ieee: Option<Eui64>,
        aps_encrypted: bool,
    },
}

/// What a trust center decision asks of its caller. The caller builds every frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a Transport-Key carrying the network key directly to our own child. It is
    /// encrypted with the key-transport key of `link_key`.
    SendNetworkKey {
        destination: Nwk,
        device: Eui64,
        link_key: Key,
    },
    /// Tunnel a Transport-Key carrying the network key through a joiner's parent
    /// router (spec 4.6.3.7). It is encrypted with the key-transport key of
    /// `link_key`.
    TunnelNetworkKey {
        router: Nwk,
        device: Eui64,
        link_key: Key,
    },
    /// Send a Transport-Key carrying a new trust center link key, secured with the
    /// key-pair entry that decrypted the request (spec 4.7.3.8 step 2).
    SendLinkKey {
        destination: Nwk,
        device: Eui64,
        key: Key,
        applied_key: AppliedKey,
    },
    /// Send a Confirm-Key with `status`, APS-encrypted with the device's link key when
    /// `encrypted` is set.
    SendConfirmKey {
        destination: Nwk,
        device: Eui64,
        status: u8,
        encrypted: bool,
    },
    /// A device joined or rejoined as `nwk`: map the address, starting a new session.
    MapAddress { nwk: Nwk, eui64: Eui64 },
    /// The device attached to another parent: forget it as our child.
    ForgetMovedChild { eui64: Eui64, new_parent: Nwk },
    /// A device's link key changed: store the key it has to store now, or erase the
    /// stored one.
    LinkKeyChanged { ieee: Eui64 },
    /// The device proved it holds `key` (spec 4.7.3.3): store it, then send a successful
    /// Confirm-Key, once the key is stored and still the device's. The device uses the
    /// key once it is confirmed, so a restart must not lose it.
    ConfirmLinkKey {
        destination: Nwk,
        device: Eui64,
        key: Key,
    },
    /// A device joined through `parent`, learned from its Update-Device.
    DeviceJoined { nwk: Nwk, ieee: Eui64, parent: Nwk },
    /// A router reported that its child left. `router_ieee` is the router's EUI64 when
    /// it is known.
    DeviceLeft {
        nwk: Nwk,
        ieee: Eui64,
        router: Nwk,
        router_ieee: Option<Eui64>,
    },
}

impl TrustCenter {
    /// Open (`Some`) or close (`None`) the window in which new devices may join through a
    /// router.
    pub const fn permit_joins(&mut self, until: Option<Instant>) {
        self.joins_until = until;
    }

    fn permitting_joins(&self, now: Instant) -> bool {
        self.joins_until.is_some_and(|deadline| deadline > now)
    }

    /// Spec 4.7.3.6: an unsecured / trust center rejoin re-delivers the network key. It
    /// is only safe for a device that already holds a unique link key (so the key is not
    /// exposed under the well-known key); the `allow_unsecured_rejoins` policy overrides
    /// this for migration scenarios.
    pub fn may_rejoin_unsecured(
        &self,
        aps_security: &ApsSecurity,
        tunables: &Tunables,
        eui64: Eui64,
    ) -> bool {
        tunables.allow_unsecured_rejoins() || self.has_unique_link_key(aps_security, eui64)
    }

    /// The link key the network key is delivered under. A factory-new joiner only knows
    /// the well-known key (or its provisional install-code key), while a rejoining device
    /// holds whatever key it was last issued, possibly derived from a TCLK seed by the
    /// network's previous owner.
    pub fn link_key_for_network_key(
        &self,
        aps_security: &ApsSecurity,
        eui64: Eui64,
        join_kind: JoinKind,
    ) -> Key {
        match join_kind {
            JoinKind::New => self.join_link_key(aps_security, eui64),
            JoinKind::Rejoin => self.device_link_key(aps_security, eui64),
        }
    }

    /// A device is joining fresh: reset its link key state. A provisional key kept in
    /// effect is not stored: it is stored once the device verifies it. A verified key the
    /// join removed is erased.
    pub fn begin_join(&mut self, aps_security: &mut ApsSecurity, eui64: Eui64) -> Action {
        if self.reset_link_key_state(aps_security, eui64).is_some() {
            tracing::info!("Device {eui64:?} is joining with its provisional link key");
        }

        Action::LinkKeyChanged { ieee: eui64 }
    }

    /// Zigbee spec 4.6.3.2.2: a router notifies us that a device joined (or rejoined)
    /// through it. For unsecured joins, the network key is delivered through the router
    /// via a Tunnel command.
    ///
    /// An Update-Device sent by us is about our own child. It skips the over-the-air
    /// checks and the join window: our parent half admitted the device through the
    /// beacon's window. It also skips the address mapping, which our parent half makes
    /// before it answers the device. The network key goes to the child directly instead
    /// of through a tunnel.
    pub fn handle_update_device(
        &mut self,
        aps_security: &mut ApsSecurity,
        address_map: &AddressMap,
        tunables: &Tunables,
        now: Instant,
        sender: UpdateDeviceSender,
        update: &ApsUpdateDeviceCommandFrame,
    ) -> Vec<Action> {
        let mut actions = Vec::new();

        let (router, router_ieee, local) = match sender {
            UpdateDeviceSender::Us { nwk } => (nwk, None, true),
            UpdateDeviceSender::Router {
                nwk,
                ieee,
                aps_encrypted,
            } => {
                let ieee = ieee.or_else(|| address_map.eui64_for(nwk));

                // Spec Table 4-7: Update-Device must be APS-encrypted when we share a
                // unique link key with the relaying router. Drop an unencrypted one from
                // such a router unless policy explicitly allows it.
                if !aps_encrypted
                    && !tunables.allow_unencrypted_router_device_update()
                    && let Some(ieee) = ieee
                    && self.has_unique_link_key(aps_security, ieee)
                {
                    tracing::warn!(
                        "Dropping unencrypted Update-Device from router {nwk:?} \
                         ({ieee:?}) that holds a unique link key"
                    );
                    return actions;
                }

                (nwk, ieee, false)
            }
        };

        tracing::info!(
            "Device {:?} ({:?}) update from router {router:?}: {:?}",
            update.device_address,
            update.device_short_address,
            update.status
        );

        let device = update.device_address;
        let nwk = update.device_short_address;

        // A join or rejoin through a router is authoritative evidence the device is
        // no longer our child: a stale child entry would keep hijacking its unicasts
        // into our indirect queue
        if !local && !matches!(update.status, ApsUpdateDeviceStatus::DeviceLeft) {
            actions.push(Action::ForgetMovedChild {
                eui64: device,
                new_parent: router,
            });
        }

        match update.status {
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin => {
                // A new join through a router is only authorized while the trust
                // center window is open; otherwise we withhold the key and let the
                // joiner time out (spec 4.6.3.2)
                if !local && !self.permitting_joins(now) {
                    tracing::info!(
                        "Joins not permitted, ignoring unsecured join of {device:?} via {router:?}"
                    );
                    return actions;
                }

                actions.push(self.begin_join(aps_security, device));
                if !local {
                    actions.push(Action::MapAddress { nwk, eui64: device });
                }
                let link_key = self.link_key_for_network_key(aps_security, device, JoinKind::New);
                actions.push(network_key_delivery(local, router, nwk, device, link_key));
                actions.push(Action::DeviceJoined {
                    nwk,
                    ieee: device,
                    parent: router,
                });
            }
            ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin => {
                // Spec 4.7.3.6: a trust center rejoin requires a unique link key, since
                // the network key would otherwise be tunneled encrypted with the well-
                // known key. Reject unless the device has one (or policy allows it).
                if !self.may_rejoin_unsecured(aps_security, tunables, device) {
                    tracing::warn!(
                        "Rejecting trust center rejoin from {device:?} without a unique link key"
                    );
                    return actions;
                }

                if !local {
                    actions.push(Action::MapAddress { nwk, eui64: device });
                }
                let link_key =
                    self.link_key_for_network_key(aps_security, device, JoinKind::Rejoin);
                actions.push(network_key_delivery(local, router, nwk, device, link_key));
                actions.push(Action::DeviceJoined {
                    nwk,
                    ieee: device,
                    parent: router,
                });
            }
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin => {
                if !local {
                    actions.push(Action::MapAddress { nwk, eui64: device });
                }
                actions.push(Action::DeviceJoined {
                    nwk,
                    ieee: device,
                    parent: router,
                });
            }
            // Spec 4.4.3.2.3: informative only, no action is taken beyond notifying the
            // client
            ApsUpdateDeviceStatus::DeviceLeft => {
                actions.push(Action::DeviceLeft {
                    nwk,
                    ieee: device,
                    router,
                    router_ieee,
                });
            }
        }

        actions
    }

    /// Zigbee spec 4.7.3.8: a device requests a unique trust center link key to replace
    /// the well-known key it joined with. `aps_secured` is the request's APS security
    /// bit, `aps_source` the EUI64 whose link key decrypted it, and `applied_key` which
    /// key that was. `fresh_key` is used when no TCLK seed is configured.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_request_key(
        &mut self,
        aps_security: &ApsSecurity,
        address_map: &AddressMap,
        sender: Nwk,
        aps_secured: bool,
        aps_source: Option<Eui64>,
        applied_key: Option<AppliedKey>,
        request: &ApsRequestKeyCommandFrame,
        fresh_key: Key,
    ) -> Option<Action> {
        if request.key_type != ApsRequestKeyType::TrustCenterLinkKey {
            tracing::warn!(
                "Application link keys are not supported, ignoring request: {request:?}"
            );
            return None;
        }

        // The spec mandates that request key commands be APS encrypted
        if !aps_secured {
            tracing::warn!("Ignoring unencrypted request key command from {sender:?}");
            return None;
        }

        let Some(source_ieee) = aps_source else {
            tracing::warn!("Request key command has no extended source, ignoring");
            return None;
        };

        // Spec 4.7.3.8 step 2: the claimed source (the EUI64 whose link key decrypted
        // the request, and to which the new key will be delivered) must be the device
        // that actually sent the frame, resolved via our trusted address map rather than
        // the spoofable NWK header. Otherwise an attacker who knows the well-known key
        // could request - and receive - a fresh unique key minted for a victim's EUI64.
        // An unmappable sender cannot be bound to the claim, so it is rejected.
        let sender_ieee = address_map.eui64_for(sender);
        if sender_ieee != Some(source_ieee) {
            tracing::warn!(
                "Ignoring request key from {sender:?} ({sender_ieee:?}) claiming source {source_ieee:?}"
            );
            return None;
        }

        // The reply reuses whichever key decrypted the request (spec 4.7.3.8 step 2): the
        // key the device actually holds. A secured request always has one.
        let applied_key = applied_key?;

        // Spec 4.7.3.8 step 2: the request must be secured with the device's key-pair
        // entry. The network key is no such entry and any device on the network holds
        // it, so it must not replace a pending key the device may already have received.
        if !applied_key.is_link_key() {
            tracing::warn!("Ignoring request key from {source_ieee:?} not secured with a link key");
            return None;
        }

        tracing::info!("Sending a new trust center link key to {source_ieee:?}");

        // The key is persisted only once the device proves possession via Verify-Key
        // (see `handle_verify_key`); a device that never completes the exchange must not
        // leave a stored key behind, and its old key stays usable in the meantime.
        let key = self.issue_device_key(aps_security, source_ieee, fresh_key, applied_key);

        Some(Action::SendLinkKey {
            destination: sender,
            device: source_ieee,
            key,
            applied_key,
        })
    }

    /// Zigbee spec 4.4.8.1: a device proves possession of its new link key by sending a
    /// keyed hash of it, which we acknowledge with a Confirm-Key command. `sender_ieee`
    /// is the sender's EUI64 from the NWK header, if present.
    pub fn handle_verify_key(
        &mut self,
        aps_security: &mut ApsSecurity,
        address_map: &AddressMap,
        sender: Nwk,
        sender_ieee: Option<Eui64>,
        verify: &ApsVerifyKeyCommandFrame,
    ) -> Vec<Action> {
        let mut actions = Vec::new();

        if verify.standard_key_type != ApsStandardKeyType::TrustCenterLinkKey {
            tracing::warn!("Ignoring verify key for unsupported key type: {verify:?}");
            return actions;
        }

        // Verify-Key is sent unencrypted, so its body `source_address` is attacker-
        // controllable. Cross-check it against the NWK-resolved sender EUI64 when we
        // know it and drop on mismatch: this rejects spoofed addresses and closes the
        // entry-existence oracle (the encrypted-vs-unencrypted Confirm-Key reply would
        // otherwise reveal whether a stored key exists for an arbitrary EUI64). When
        // the sender's EUI64 is genuinely unknown (early join), fall back to the body
        // value.
        let sender_ieee = sender_ieee.or_else(|| address_map.eui64_for(sender));

        if let Some(sender_ieee) = sender_ieee
            && sender_ieee != verify.source_address
        {
            tracing::warn!(
                "Ignoring verify key from {sender_ieee:?} claiming mismatched source {:?}",
                verify.source_address
            );
            return actions;
        }

        let device = verify.source_address;

        let status =
            match self.verify_device_key(aps_security, device, &verify.initiator_verify_key_hash.0)
            {
                None => {
                    tracing::warn!("Verify key from {device:?} without a stored link key");
                    // Spec 4.4.8.1.3: failures for unknown devices are sent unencrypted
                    actions.push(Action::SendConfirmKey {
                        destination: sender,
                        device,
                        status: APS_STATUS_SECURITY_FAIL,
                        encrypted: false,
                    });
                    return actions;
                }
                Some(true) => {
                    tracing::info!("Device {device:?} verified its trust center link key");

                    // Stored only now that the device has proven possession (spec
                    // 4.7.3.3): the pending key has been promoted to the device's key
                    actions.push(Action::ConfirmLinkKey {
                        destination: sender,
                        device,
                        key: self.device_link_key(aps_security, device),
                    });
                    return actions;
                }
                Some(false) => {
                    tracing::warn!("Verify key hash mismatch for {device:?}");
                    APS_STATUS_SECURITY_FAIL
                }
            };

        actions.push(Action::SendConfirmKey {
            destination: sender,
            device,
            status,
            encrypted: true,
        });

        actions
    }
}

/// The network key goes to our own child directly, and through its parent router
/// otherwise.
const fn network_key_delivery(
    local: bool,
    router: Nwk,
    nwk: Nwk,
    device: Eui64,
    link_key: Key,
) -> Action {
    if local {
        Action::SendNetworkKey {
            destination: nwk,
            device,
            link_key,
        }
    } else {
        Action::TunnelNetworkKey {
            router,
            device,
            link_key,
        }
    }
}
