use crate::runtime::Runtime;
use ziggurat_ieee_802154::types::{Eui64, Key, Nwk};
use ziggurat_trust_center::Action;
use ziggurat_zigbee::aps::frame::{
    ApsCommandFrame, ApsCommandFrameCommand, ApsConfirmKeyCommandFrame, ApsDeliveryMode,
    ApsFrameControl, ApsFrameType, ApsRequestKeyCommandFrame, ApsStandardKeyType,
    ApsTransportKeyCommandFrame, ApsTransportKeyDescriptor, ApsTrustCenterLinkKeyDescriptor,
    ApsTunnelCommandFrame, ApsUpdateDeviceCommandFrame, ApsVerifyKeyCommandFrame,
};
use ziggurat_zigbee::aps::security::{AppliedKey, KeyAttributes};
use ziggurat_zigbee::nwk::frame::{Nsdu, NwkFrame, NwkRouteDiscovery, NwkSecurityHeaderKeyId};

use super::{
    Confirm, DeviceLeaveReason, EnqueueError, NwkSecurityMode, RadioPhy, RouteDirective,
    SendHandle, SendMode, TxPolicy, Unicast, ZigbeeCore, ZigbeeNotification, ZigbeeStack,
};

impl<P: RadioPhy, R: Runtime> ZigbeeStack<P, R> {
    /// Register an install-code-derived link key for a device expected to join:
    /// an `apsDeviceKeyPairSet` entry with `PROVISIONAL_KEY` attributes that
    /// replaces the well-known key for that device's network key delivery.
    pub fn set_provisional_key(&self, ieee: Eui64, key: Key) {
        tracing::info!("Registered provisional link key for {ieee:?}");

        let mut guard = self.core();
        let core = &mut *guard;
        match &core.trust_center {
            Some(trust_center) => {
                trust_center.set_provisional_key(&mut core.aib.aps_security, ieee, key);
            }
            // Without a trust center the key goes straight into the key table
            None => {
                core.aib
                    .aps_security
                    .set_device_key(ieee, key, KeyAttributes::Provisional);
            }
        }
        drop(guard);
    }

    pub(super) fn handle_update_device(
        &self,
        nwk_frame: &NwkFrame,
        update: &ApsUpdateDeviceCommandFrame,
        aps_encrypted: bool,
    ) {
        let now = self.core_now();

        let mut guard = self.core();
        let core = &mut *guard;
        let actions = core
            .trust_center
            .as_mut()
            .expect("Update-Device is handled only on the trust center")
            .handle_update_device(
                &mut core.aib.aps_security,
                &core.nib.address_map,
                &self.tunables,
                now,
                nwk_frame.nwk_header.source,
                nwk_frame.nwk_header.source_ieee,
                aps_encrypted,
                update,
            );
        drop(guard);

        self.run_trust_center_actions(actions);
    }

    pub(super) fn handle_request_key(
        &self,
        nwk_frame: &NwkFrame,
        command_frame: &ApsCommandFrame,
        request: &ApsRequestKeyCommandFrame,
        aps_source_ieee: Option<Eui64>,
        applied_key: Option<AppliedKey>,
    ) {
        let fresh_key = Key(crate::rng::random_array::<R, 16>());

        let mut guard = self.core();
        let core = &mut *guard;
        let action = core
            .trust_center
            .as_mut()
            .expect("Request-Key is handled only on the trust center")
            .handle_request_key(
                &core.aib.aps_security,
                &core.nib.address_map,
                nwk_frame.nwk_header.source,
                command_frame.frame_control.security,
                aps_source_ieee,
                applied_key,
                request,
                fresh_key,
            );
        drop(guard);

        self.run_trust_center_actions(action);
    }

    pub(super) fn handle_verify_key(
        &self,
        nwk_frame: &NwkFrame,
        verify: &ApsVerifyKeyCommandFrame,
    ) {
        let mut guard = self.core();
        let core = &mut *guard;
        let actions = core
            .trust_center
            .as_mut()
            .expect("Verify-Key is handled only on the trust center")
            .handle_verify_key(
                &mut core.aib.aps_security,
                &core.nib.address_map,
                nwk_frame.nwk_header.source,
                nwk_frame.nwk_header.source_ieee,
                verify,
            );
        drop(guard);

        self.run_trust_center_actions(actions);
    }

    /// Carry out the trust center's actions, in order.
    pub(super) fn run_trust_center_actions(&self, actions: impl IntoIterator<Item = Action>) {
        for action in actions {
            match action {
                Action::TunnelNetworkKey {
                    router,
                    device,
                    link_key,
                } => self.send_tunneled_network_key(router, device, &link_key),
                Action::SendLinkKey {
                    destination,
                    device,
                    key,
                    applied_key,
                } => self.send_link_key(destination, device, key, applied_key),
                Action::SendConfirmKey {
                    destination,
                    device,
                    status,
                    encrypted,
                } => self.send_confirm_key(destination, device, status, encrypted),
                Action::MapAddress { nwk, eui64 } => self.update_nwk_eui64_mapping(nwk, eui64),
                Action::ForgetMovedChild { eui64, new_parent } => {
                    self.forget_moved_child(eui64, new_parent);
                }
                Action::PersistLinkKey { ieee, key } => {
                    self.push_notification(ZigbeeNotification::LinkKeyUpdate { ieee, key });
                }
                Action::DeviceJoined { nwk, ieee, parent } => {
                    self.push_notification(ZigbeeNotification::DeviceJoined {
                        nwk,
                        ieee,
                        parent,
                        // Learned via the router's Update-Device, which carries no capability
                        device_type: None,
                        rx_on_when_idle: true,
                    });
                }
                Action::DeviceLeft {
                    nwk,
                    ieee,
                    router,
                    router_ieee,
                } => {
                    self.push_notification(ZigbeeNotification::DeviceLeft {
                        nwk,
                        ieee: Some(ieee),
                        reason: DeviceLeaveReason::RouterReported {
                            router,
                            router_ieee,
                        },
                    });
                }
            }
        }
    }

    /// Send a serialized APS frame to an on-network device, with NWK security.
    fn send_secured_aps_payload(
        &self,
        destination: Nwk,
        payload: Nsdu,
    ) -> Result<SendHandle, EnqueueError> {
        // Routed delivery to a non-neighbor must be allowed to discover a route (NWK data
        // frames default to suppressing discovery).
        let network_address = self.core().nib.network_address;
        let nwk_frame = self
            .nwk_data_frame(network_address, destination, payload)
            .with_discover_route(NwkRouteDiscovery::Enable);

        self.send_unicast(Unicast {
            frame: nwk_frame,
            security: NwkSecurityMode::NetworkKey,
            mode: if self.sends_directly_to(destination) {
                SendMode::Direct
            } else {
                SendMode::Route(RouteDirective::StackDecides)
            },
            policy: TxPolicy::STACK_CRITICAL,
            confirm: Confirm::OnHandoff,
        })
    }

    /// Send a new trust center link key in a Transport-Key command, secured with the
    /// key-pair entry that decrypted the request.
    fn send_link_key(&self, destination: Nwk, device: Eui64, key: Key, applied_key: AppliedKey) {
        let transport_key_command = ApsCommandFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Command,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0b0,
                security: true,
                ack_request: false,
                extended_header: false,
            },
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::TransportKey(ApsTransportKeyCommandFrame {
                standard_key_type: ApsStandardKeyType::TrustCenterLinkKey,
                key_descriptor: ApsTransportKeyDescriptor::TrustCenterLinkKey(
                    ApsTrustCenterLinkKeyDescriptor {
                        key,
                        destination_address: device,
                        source_address: self.state.ieee_address,
                    },
                ),
            }),
        };

        let mut guard = self.core();
        let core = &mut *guard;
        let unkeyed = ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), device);
        let encrypted_command = core.aib.aps_security.encrypt_command_with_applied_key(
            device,
            applied_key,
            NwkSecurityHeaderKeyId::KeyLoadKey,
            &transport_key_command,
            unkeyed,
        );
        drop(guard);
        let Some(encrypted_command) = encrypted_command else {
            return;
        };

        self.persist_aps_frame_counter();
        self.send_secured_aps_payload(destination, encrypted_command.to_bytes())
            .map_err(|err| tracing::warn!("Failed to send transport key to {device:?}: {err}"))
            .ok();
    }

    fn send_confirm_key(
        &self,
        destination: Nwk,
        destination_eui64: Eui64,
        status: u8,
        encrypted: bool,
    ) {
        let confirm_key_command = ApsCommandFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Command,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0b0,
                security: encrypted,
                ack_request: false,
                extended_header: false,
            },
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::ConfirmKey(ApsConfirmKeyCommandFrame {
                status,
                standard_key_type: ApsStandardKeyType::TrustCenterLinkKey,
                destination_address: destination_eui64,
            }),
        };

        let payload = if encrypted {
            // Confirm key commands are APS encrypted with the link key itself, i.e. the
            // "data key" (spec 4.4.1.3)
            let mut guard = self.core();
            let core = &mut *guard;
            let unkeyed =
                ZigbeeCore::unkeyed_link_key(core.trust_center.as_ref(), destination_eui64);
            let encrypted = core.aib.aps_security.encrypt_command(
                destination_eui64,
                NwkSecurityHeaderKeyId::DataKey,
                &confirm_key_command,
                unkeyed,
            );
            drop(guard);

            self.persist_aps_frame_counter();
            encrypted.to_bytes()
        } else {
            confirm_key_command.to_bytes()
        };

        self.send_secured_aps_payload(destination, payload)
            .map_err(|err| {
                tracing::warn!("Failed to send confirm key to {destination_eui64:?}: {err}")
            })
            .ok();
    }

    /// Zigbee spec 4.6.3.7: wrap an APS-encrypted Transport Key command in a Tunnel
    /// command so a parent router can forward it to a joiner we cannot reach directly.
    fn send_tunneled_network_key(&self, router_nwk: Nwk, device_eui64: Eui64, link_key: &Key) {
        let encrypted_transport_key =
            self.build_encrypted_network_key_transport(device_eui64, link_key);

        let tunnel_command = ApsCommandFrame {
            frame_control: ApsFrameControl {
                frame_type: ApsFrameType::Command,
                delivery_mode: ApsDeliveryMode::Unicast,
                reserved1: 0b0,
                // Tunnel commands themselves are never APS encrypted (spec 4.4.1.3)
                security: false,
                ack_request: false,
                extended_header: false,
            },
            counter: self.next_aps_counter(),
            command: ApsCommandFrameCommand::Tunnel(ApsTunnelCommandFrame {
                destination_address: device_eui64,
                tunneled_frame: encrypted_transport_key,
            }),
        };

        self.send_secured_aps_payload(router_nwk, tunnel_command.to_bytes()).map_err(|err| tracing::warn!("Failed to send tunneled network key to {device_eui64:?} via {router_nwk:?}: {err}")).ok();
    }
}
