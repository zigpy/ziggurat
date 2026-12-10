use crate::runtime::Runtime;
use crate::ziggurat_ieee_802154::Ieee802154Address;
use ziggurat_ieee_802154::types::{Eui64, Nwk};
use ziggurat_phy::{RadioError, RadioPhy, SecondaryPhy};

use ziggurat_zigbee::nwk::commands::{NwkCommand, NwkLeaveCommand};
use ziggurat_zigbee::nwk::unauthenticated_children::NeighborEntry;

use super::{
    Confirm, DeviceLeaveReason, Frame, NwkSecurityMode, TxPolicy, ZigbeeNotification, ZigbeeStack,
};

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Fail the frames awaiting a device's poll under `nwk`, and under `eui64` when
    /// given: it is no longer a child, or it rejoined.
    pub(super) fn drop_indirect_transactions(&self, eui64: Option<Eui64>, nwk: Nwk) {
        let mut core = self.core();
        core.sends.drop_indirect_unicasts(eui64, nwk);
        self.commit_sends(core);
    }

    /// Spec 3.6.10.4: a poll from a device with no neighbor table entry is answered
    /// with an indirectly delivered leave (request=1, rejoin=1), telling the stale
    /// child to re-attach through the rejoin path.
    pub(super) fn queue_leave_for_stale_child(&self, nwk: Nwk) {
        let destination = Ieee802154Address::Nwk(nwk);

        // One queued leave at a time, or every poll until extraction would add one
        if self.core().sends.has_unicast_awaiting_poll(destination) {
            return;
        }

        tracing::info!("Poll from unknown device {nwk:?}, queueing a leave request");

        // Spec 3.6.10.4.1: no destination IEEE address is included
        let network_address = self.core().nib.network_address;
        let mut nwk_frame = self
            .nwk_command_frame(
                network_address,
                nwk,
                NwkCommand::Leave(NwkLeaveCommand {
                    rejoin: true,
                    request: true,
                    remove_children: false,
                }),
            )
            .with_radius(1);
        nwk_frame.nwk_header.sequence_number = self.next_nwk_sequence_number();

        // Fire-and-forget: an expiry (the stale child never polled again) is only
        // worth a log line.
        self.enqueue_unicast(
            Frame::nwk(nwk_frame, NwkSecurityMode::NetworkKey),
            TxPolicy::STACK_CRITICAL,
            Confirm::OnHandoff,
            nwk,
            Some(destination),
        );
    }

    /// Mirrors the devices with frames awaiting their poll into the RCP source address
    /// match table: auto-ACKs to MAC Data Requests carry frame-pending=1 exactly for the
    /// devices that have something queued.
    pub(super) async fn src_match_sync_task(&self) {
        loop {
            self.src_match_sync.notified().await;

            // Failures are not retried here: persistent spinel failures trigger the
            // reset recovery path, which rewrites the table with the rest of the
            // radio configuration
            if let Err(err) = self.write_src_match_table().await {
                tracing::error!("Failed to write the source address match table: {err}");
            }
        }
    }

    /// Replace the RCP source address match table with the addresses of every device
    /// that has a frame awaiting its poll. An unchanged table is not rewritten.
    pub(super) async fn write_src_match_table(&self) -> Result<(), RadioError> {
        let table = {
            let core = self.core();
            core.sends
                .poll_addresses(|eui64| core.nib.poll_short_address(eui64))
        };

        if *self.src_match_written.lock() == table {
            return Ok(());
        }

        tracing::debug!(
            "Writing source address match table: {:?} {:?}",
            table.short_addresses,
            table.extended_addresses
        );

        self.radio
            .set_frame_pending_table(
                table.short_addresses.as_slice(),
                table.extended_addresses.as_slice(),
            )
            .await?;

        *self.src_match_written.lock() = table;

        Ok(())
    }

    /// Evicts children whose keepalive deadline has lapsed (spec 3.6.10.1). Sleeps
    /// until the earliest deadline, woken early when a new or renegotiated child entry
    /// could move it closer; keepalive refreshes only push deadlines out and need no
    /// wake.
    pub(super) async fn child_timeout_task(&self) {
        loop {
            self.evict_timed_out_children();
            self.expire_unauthenticated_children();

            let (keepalive, security_timer) = {
                let core = self.core();
                (
                    core.nib.neighbors.next_child_timeout(),
                    core.nib.unauthenticated_children.next_security_timer(),
                )
            };
            let next_timeout = keepalive.into_iter().chain(security_timer).min();
            match next_timeout {
                Some(deadline) => {
                    let _ = self
                        .timeout_at_core(deadline, self.maintenance_wake.notified())
                        .await;
                }
                None => self.maintenance_wake.notified().await,
            }
        }
    }

    /// Spec 3.6.1.4.1.1: delete the unauthenticated children whose SecurityTimer ran
    /// out. A trust center may refuse a device by sending nothing (spec 4.6.3.2.2).
    /// Nothing but the entry and the frames waiting for its poll was kept for it.
    fn expire_unauthenticated_children(&self) {
        let now = self.core_now();
        let expired = self.core().nib.unauthenticated_children.expire(now);

        for attached in expired {
            let eui64 = attached.eui64;
            tracing::warn!("Child {eui64:?} did not authenticate in time, deleting it");

            // A device already in the neighbor table keeps the frames that wait for it
            if let NeighborEntry::New(child) = attached.entry {
                self.drop_indirect_transactions(Some(eui64), child.network_address);
            }
        }
    }

    fn evict_timed_out_children(&self) {
        let evicted = self
            .core()
            .nib
            .neighbors
            .evict_timed_out_children(self.core_now());

        for (eui64, nwk) in evicted {
            tracing::warn!("Child {eui64:?} ({nwk:?}) timed out without a keepalive, evicting");

            // The address map entry and any negotiated link key are kept so that the
            // device can rejoin later (mirrors `handle_leave`)
            self.drop_indirect_transactions(Some(eui64), nwk);
            self.core().nib.routing.remove_route(nwk);

            self.push_notification(ZigbeeNotification::DeviceLeft {
                nwk,
                ieee: Some(eui64),
                reason: DeviceLeaveReason::KeepaliveTimeout,
            });
        }
    }
}
