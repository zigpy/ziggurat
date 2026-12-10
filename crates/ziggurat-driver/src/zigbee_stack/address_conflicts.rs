use super::TrafficClass;
use crate::runtime::Runtime;
use ziggurat_ieee_802154::types::Nwk;
use ziggurat_zigbee::nwk::frame::BROADCAST_RX_ON_WHEN_IDLE;

use ziggurat_zigbee::nwk::commands::{NwkCommand, NwkNetworkStatus, NwkNetworkStatusCommand};

use super::{
    AddrConflictSource, Broadcast, NwkSecurityMode, RadioPhy, SecondaryPhy, TxPolicy, TxPriority,
    ZigbeeStack,
};

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Spec 3.6.1.10.5: two devices use the same network address. The network is
    /// notified unless we learned of the conflict from such a notification; end
    /// device children are moved to a fresh address; routers resolve on their own.
    pub(super) fn handle_address_conflict(&self, address: Nwk, source: AddrConflictSource) {
        // Spec 3.6.1.10.5: a locally detected conflict is reported to the network with
        // a jittered Network Status broadcast
        let now = self.core_now();
        let window = self.tunables.broadcast_delivery_time();
        let report_jitter = self.broadcast_jitter();

        let is_new =
            self.core()
                .address_conflicts
                .detect(address, source, now, window, report_jitter);

        if !is_new {
            return;
        }

        tracing::warn!("Address conflict detected on {address:?}");

        if source == AddrConflictSource::Local {
            self.address_conflict_wake.notify_one();
        }

        let network_address = self.core().nib.network_address;
        if address == network_address {
            // A coordinator never changes its address (spec 3.6.1.10.5); the
            // notification tells the conflicting device to move
            tracing::error!("Another device is using our own network address");
            return;
        }

        if let Some(child_eui64) = self.end_device_child_eui64(address) {
            self.reassign_child_address(child_eui64, address);
            return;
        }

        // Routers resolve their own conflicts after hearing the notification. Until
        // one announces itself we cannot tell which device a frame to the address
        // would reach, so sends held for it fail
        let mut core = self.core();
        core.nib.address_map.forget_address(address);
        self.forget_nwk_state_in(core, address);
    }

    /// The address-conflict report reactor: a single long-lived task owning the
    /// jittered Network Status broadcasts (spec 3.6.1.10.5). Sleeps to the earliest
    /// owed report, then sends every due report another device hasn't already made.
    pub(super) async fn address_conflict_task(&self) {
        loop {
            let next_report = self.core().address_conflicts.next_report();

            match next_report {
                Some(deadline) => {
                    let _ = self
                        .timeout_at_core(deadline, self.address_conflict_wake.notified())
                        .await;
                }
                None => self.address_conflict_wake.notified().await,
            }

            self.drive_conflict_reports();
        }
    }

    /// One reactor pass: broadcast every due report, unless another device's report
    /// arrived during the jitter window.
    fn drive_conflict_reports(&self) {
        let now = self.core_now();
        let (network_address, due) = {
            let mut core = self.core();
            let due = core.address_conflicts.take_due_reports(now);
            (core.nib.network_address, due)
        };

        for address in due {
            let conflict_frame = self.nwk_command_frame(
                network_address,
                BROADCAST_RX_ON_WHEN_IDLE,
                NwkCommand::NetworkStatus(NwkNetworkStatusCommand {
                    status_code: NwkNetworkStatus::AddressConflict,
                    network_address: address,
                }),
            );

            // The retransmit reactor owns the rebroadcasts; the jitter was applied by
            // the report deadline, and the cancel-if-already-reported check above.
            if let Err(err) = self.send_broadcast(Broadcast {
                frame: conflict_frame,
                security: NwkSecurityMode::NetworkKey,
                policy: TxPolicy {
                    priority: TxPriority::UserNormal,
                    class: TrafficClass::Critical,
                },
            }) {
                tracing::warn!("Failed to broadcast address conflict report: {err}");
            }
        }
    }
}
