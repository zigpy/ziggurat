//! Unauthenticated children (spec 3.6.1.4.1.1): devices that attached to us without the
//! network key.
//!
//! They attached by association or a trust center rejoin, and anyone can send those
//! requests. Nothing about such a device is trusted until it sends a frame secured with
//! the network key (spec 4.3.1.2 step 8). Until then it waits here, apart from the
//! neighbor table and the address map, and is deleted when its SecurityTimer runs out.
//!
//! An unsecured request writes only this table. It reads the neighbor table to decide,
//! and never writes it: a device enters the neighbor table only through
//! [`Neighbors::upsert_child`], which takes an [`Authenticated`] proof.

use alloc::vec::Vec;

use ziggurat_ieee_802154::types::{Eui64, Nwk};

use crate::Instant;
use crate::aps::frame::ApsUpdateDeviceStatus;
use crate::constants::{APS_SECURITY_TIMEOUT, Tunables};
use crate::flat_map::FlatMap;
use crate::nwk::NwkDeviceType;
use crate::nwk::neighbors::{ChildDescriptor, Neighbors, Relationship};
use crate::nwk::security::Authenticated;

/// An unsecured join or rejoin request, as the device describes itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachRequest {
    pub eui64: Eui64,
    /// The address a rejoining device asks to keep. An associating device has none.
    pub requested_address: Option<Nwk>,
    pub device_type: NwkDeviceType,
    pub rx_on_when_idle: bool,
}

/// Why an unsecured join or rejoin request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachRefusal {
    /// Spec 3.6.1.6.1.3 step 3: the rejoin request names a neighbor but does not match its
    /// entry. Or an association names our parent or the coordinator
    Mismatch,
    /// No child slot is left for a new end device
    AtCapacity,
    /// Too many devices are attaching at once
    TooManyAttaching,
}

/// The neighbor table entry an unauthenticated child has once it authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeighborEntry {
    /// A device new to the neighbor table enters it as described
    New(ChildDescriptor),
    /// A device already in the neighbor table keeps its entry as it is. Spec
    /// 3.6.1.6.1.3: unsecured frames must not rewrite a neighbor's entry.
    Existing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnauthenticatedChild {
    pub eui64: Eui64,
    pub entry: NeighborEntry,
    /// What it attached with. Its neighbor table entry may differ until its Device_annce
    pub rx_on_when_idle: bool,
    /// How it attached, as reported to the trust center: `StandardDeviceUnsecuredJoin`
    /// or `StandardDeviceTrustCenterRejoin`
    pub status: ApsUpdateDeviceStatus,
    /// When the spec's SecurityTimer reaches zero and the child is deleted
    pub security_timer: Instant,
}

impl UnauthenticatedChild {
    const fn new_child(&self) -> Option<&ChildDescriptor> {
        match &self.entry {
            NeighborEntry::New(child) => Some(child),
            NeighborEntry::Existing => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct UnauthenticatedChildren {
    children: FlatMap<Eui64, UnauthenticatedChild>,
}

impl UnauthenticatedChildren {
    /// Spec 3.6.1.6.1.3: keep a device that attached without the network key, with its
    /// SecurityTimer set to apsSecurityTimeOutPeriod (spec 3.6.1.4.1.1). `status` is how
    /// it attached. Returns the address it gets.
    ///
    /// A device already in the neighbor table keeps its entry as it is. A rejoin must
    /// match the entry. An association may differ, for example after a firmware change: the
    /// device's secured Device_annce then updates the entry. A new device gets the address
    /// `allocate` picks. A request replaces an earlier one of the same device.
    pub fn attach(
        &mut self,
        request: AttachRequest,
        status: ApsUpdateDeviceStatus,
        neighbors: &Neighbors,
        now: Instant,
        tunables: &Tunables,
        allocate: impl FnOnce(&Self) -> Nwk,
    ) -> Result<Nwk, AttachRefusal> {
        let eui64 = request.eui64;

        let (entry, address) = if let Some(existing) = neighbors.entry(eui64) {
            let same_capabilities = existing.device_type == request.device_type
                && existing.rx_on_when_idle == request.rx_on_when_idle;
            let same_address = request
                .requested_address
                .is_none_or(|requested| requested == existing.network_address);
            // Only an association comes without an address
            let may_change = request.requested_address.is_none()
                && existing.network_address != Nwk(0x0000)
                && existing.relationship != Relationship::Parent;
            if !same_address || !(same_capabilities || may_change) {
                return Err(AttachRefusal::Mismatch);
            }

            (NeighborEntry::Existing, existing.network_address)
        } else {
            let max_children = usize::from(tunables.max_children());
            if !self.has_child_slot_for(eui64, request.device_type, neighbors, max_children) {
                return Err(AttachRefusal::AtCapacity);
            }

            // Spec 3.6.10.5: end device children start with the default keepalive
            // timeout; router children are not aged
            let device_timeout = (request.device_type == NwkDeviceType::EndDevice)
                .then(|| tunables.end_device_timeout_default().duration());
            let address = allocate(self);
            let child = ChildDescriptor {
                eui64,
                network_address: address,
                device_type: request.device_type,
                rx_on_when_idle: request.rx_on_when_idle,
                device_timeout,
            };

            (NeighborEntry::New(child), address)
        };

        let capacity = usize::from(tunables.max_unauthenticated_children());
        if !self.children.contains_key(&eui64) && self.children.len() >= capacity {
            return Err(AttachRefusal::TooManyAttaching);
        }

        self.children.insert(
            eui64,
            UnauthenticatedChild {
                eui64,
                entry,
                rx_on_when_idle: request.rx_on_when_idle,
                status,
                security_timer: now + APS_SECURITY_TIMEOUT,
            },
        );
        Ok(address)
    }

    /// Spec 3.6.1.6.1.3: whether `eui64` may attach as `device_type`. Known devices may
    /// always attach again; a new end device needs a free child slot. Routers are never
    /// capped: they use us as the network entry point, not as a parent.
    pub fn has_child_slot_for(
        &self,
        eui64: Eui64,
        device_type: NwkDeviceType,
        neighbors: &Neighbors,
        max_children: usize,
    ) -> bool {
        device_type != NwkDeviceType::EndDevice
            || neighbors.contains(eui64)
            || self.children.contains_key(&eui64)
            || self.end_device_child_count(neighbors) < max_children
    }

    /// The number of end device children, counting the new end devices attaching to
    /// us: each takes a child slot.
    pub fn end_device_child_count(&self, neighbors: &Neighbors) -> usize {
        let attaching = self
            .children
            .values()
            .filter_map(UnauthenticatedChild::new_child)
            .filter(|child| child.device_type == NwkDeviceType::EndDevice)
            .count();

        neighbors.end_device_child_count() + attaching
    }

    /// Spec 4.3.1.2 step 8: the child that secured the frame `authenticated` proves,
    /// sent from `source`, is authenticated, and leaves the table. The frame must come
    /// from the child's address. A [`NeighborEntry::New`] child then enters the
    /// neighbor table through [`Neighbors::upsert_child`], with the same proof.
    pub fn authenticate(
        &mut self,
        authenticated: &Authenticated,
        source: Nwk,
        neighbors: &Neighbors,
    ) -> Option<UnauthenticatedChild> {
        let eui64 = authenticated.sender();
        if self.address(eui64, neighbors)? != source {
            return None;
        }

        self.children.remove(&eui64)
    }

    pub fn contains(&self, eui64: Eui64) -> bool {
        self.children.contains_key(&eui64)
    }

    /// The address of a device attaching to us: the one we gave a new device, or its
    /// neighbor table entry's.
    pub fn address(&self, eui64: Eui64, neighbors: &Neighbors) -> Option<Nwk> {
        match &self.children.get(&eui64)?.entry {
            NeighborEntry::New(child) => Some(child.network_address),
            NeighborEntry::Existing => neighbors.entry(eui64).map(|entry| entry.network_address),
        }
    }

    /// The device attaching to us at `nwk`, new or already in the neighbor table.
    pub fn attaching_at(&self, nwk: Nwk, neighbors: &Neighbors) -> Option<&UnauthenticatedChild> {
        self.children
            .values()
            .find(|child| self.address(child.eui64, neighbors) == Some(nwk))
    }

    /// The new device attaching to us that we gave `nwk`. A device already in the
    /// neighbor table is found there.
    pub fn eui64_for(&self, nwk: Nwk) -> Option<Eui64> {
        self.new_child_with_address(nwk).map(|child| child.eui64)
    }

    /// The new device attaching to us that we gave `nwk`, if it sleeps: its frames wait
    /// for its poll. A device already in the neighbor table is found there.
    pub fn sleepy_eui64(&self, nwk: Nwk) -> Option<Eui64> {
        self.new_child_with_address(nwk)
            .filter(|child| !child.rx_on_when_idle)
            .map(|child| child.eui64)
    }

    pub fn has_network_address(&self, nwk: Nwk) -> bool {
        self.new_child_with_address(nwk).is_some()
    }

    fn new_child_with_address(&self, nwk: Nwk) -> Option<&ChildDescriptor> {
        self.children
            .values()
            .filter_map(UnauthenticatedChild::new_child)
            .find(|child| child.network_address == nwk)
    }

    /// Spec 3.6.1.4.1.1: a frame we relay to the child shows that its authorization
    /// goes on, so its SecurityTimer starts again.
    pub fn reset_security_timer(&mut self, eui64: Eui64, now: Instant) {
        if let Some(entry) = self.children.get_mut(&eui64) {
            entry.security_timer = now + APS_SECURITY_TIMEOUT;
        }
    }

    /// Forget a child. Its neighbor table entry, if it has one, stays.
    pub fn remove(&mut self, eui64: Eui64) -> Option<UnauthenticatedChild> {
        self.children.remove(&eui64)
    }

    /// Delete the children whose SecurityTimer reached zero. Their neighbor table
    /// entries, if they have one, stay.
    pub fn expire(&mut self, now: Instant) -> Vec<UnauthenticatedChild> {
        self.children
            .extract_if(|_, entry| entry.security_timer <= now)
            .map(|(_, entry)| entry)
            .collect()
    }

    pub fn next_security_timer(&self) -> Option<Instant> {
        self.children
            .values()
            .map(|entry| entry.security_timer)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;
    use crate::nwk::activity::ActivityParams;

    const NOW: Instant = Instant::from_micros(0);
    const CHILD: Eui64 = Eui64([0xC1; 8]);
    const CHILD_NWK: Nwk = Nwk(0x1234);
    const UNSECURED_JOIN: ApsUpdateDeviceStatus =
        ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin;
    const ACTIVITY: ActivityParams = ActivityParams {
        initial_count: 3,
        period: Duration::from_secs(15),
    };

    fn end_device(eui64: Eui64) -> AttachRequest {
        AttachRequest {
            eui64,
            requested_address: None,
            device_type: NwkDeviceType::EndDevice,
            rx_on_when_idle: false,
        }
    }

    /// Attach a new device that gets `network_address`.
    fn attach(
        children: &mut UnauthenticatedChildren,
        neighbors: &Neighbors,
        tunables: &Tunables,
        id: u8,
        network_address: Nwk,
        now: Instant,
    ) -> Result<Nwk, AttachRefusal> {
        let request = end_device(Eui64([id; 8]));
        children.attach(request, UNSECURED_JOIN, neighbors, now, tunables, |_| {
            network_address
        })
    }

    /// A neighbor table holding `CHILD`, a sleepy end device child.
    fn neighbors_with_child() -> Neighbors {
        let mut neighbors = Neighbors::default();
        neighbors.upsert_child(
            ChildDescriptor {
                eui64: CHILD,
                network_address: CHILD_NWK,
                device_type: NwkDeviceType::EndDevice,
                rx_on_when_idle: false,
                device_timeout: Some(Duration::from_secs(60)),
            },
            None,
            NOW,
            ACTIVITY,
            &Authenticated::new(CHILD),
        );
        neighbors.take_changed_children();
        neighbors
    }

    #[test]
    fn a_full_table_refuses_new_devices_but_not_known_ones() {
        let (mut children, neighbors) = (UnauthenticatedChildren::default(), Neighbors::default());
        let tunables = Tunables::default();
        tunables.set("max_unauthenticated_children", 4).unwrap();
        for id in 0..4 {
            let address = Nwk(0x1000 + u16::from(id));
            assert_eq!(
                attach(&mut children, &neighbors, &tunables, id, address, NOW),
                Ok(address)
            );
        }

        assert_eq!(
            attach(&mut children, &neighbors, &tunables, 0xEE, Nwk(0x2000), NOW),
            Err(AttachRefusal::TooManyAttaching)
        );

        // A device retrying its request takes its own entry
        assert_eq!(
            attach(&mut children, &neighbors, &tunables, 0, Nwk(0x3000), NOW),
            Ok(Nwk(0x3000))
        );
        assert_eq!(children.eui64_for(Nwk(0x3000)), Some(Eui64([0; 8])));
        assert!(!children.has_network_address(Nwk(0x1000)));
    }

    #[test]
    fn attaching_end_devices_take_child_slots() {
        let (mut children, neighbors) = (UnauthenticatedChildren::default(), Neighbors::default());
        let tunables = Tunables::default();
        tunables.set("max_children", 1).unwrap();

        assert_eq!(
            attach(&mut children, &neighbors, &tunables, 1, Nwk(1), NOW),
            Ok(Nwk(1))
        );
        assert_eq!(
            attach(&mut children, &neighbors, &tunables, 2, Nwk(2), NOW),
            Err(AttachRefusal::AtCapacity)
        );
        // A retry of the device attaching keeps its slot
        assert_eq!(
            attach(&mut children, &neighbors, &tunables, 1, Nwk(1), NOW),
            Ok(Nwk(1))
        );
    }

    #[test]
    fn only_the_child_itself_is_authenticated() {
        let (mut children, neighbors) = (UnauthenticatedChildren::default(), Neighbors::default());
        let tunables = Tunables::default();
        attach(&mut children, &neighbors, &tunables, 1, Nwk(0x1234), NOW).unwrap();

        // Another device's frame proves nothing about the child
        let other = Authenticated::new(Eui64([2; 8]));
        assert_eq!(children.authenticate(&other, Nwk(0x1234), &neighbors), None);
        // Nor does its own frame from another address
        let child = Authenticated::new(Eui64([1; 8]));
        assert_eq!(children.authenticate(&child, Nwk(0x4321), &neighbors), None);

        let attached = children
            .authenticate(&child, Nwk(0x1234), &neighbors)
            .unwrap();
        assert!(matches!(attached.entry, NeighborEntry::New(_)));
        assert!(!children.contains(Eui64([1; 8])));
    }

    #[test]
    fn an_existing_neighbor_must_match_its_entry_and_keeps_it() {
        let (mut children, neighbors) =
            (UnauthenticatedChildren::default(), neighbors_with_child());
        let tunables = Tunables::default();
        let status = ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin;
        let allocate =
            |_: &UnauthenticatedChildren| unreachable!("a known device keeps its address");

        let request = AttachRequest {
            requested_address: Some(CHILD_NWK),
            ..end_device(CHILD)
        };
        // Spec 3.6.1.6.1.3 step 3: other capabilities or another address are refused
        let other_capabilities = AttachRequest {
            device_type: NwkDeviceType::Router,
            rx_on_when_idle: true,
            ..request
        };
        let other_address = AttachRequest {
            requested_address: Some(Nwk(0x4321)),
            ..request
        };
        for refused in [other_capabilities, other_address] {
            assert_eq!(
                children.attach(refused, status, &neighbors, NOW, &tunables, allocate),
                Err(AttachRefusal::Mismatch)
            );
        }
        assert!(!children.contains(CHILD));

        assert_eq!(
            children.attach(request, status, &neighbors, NOW, &tunables, allocate),
            Ok(CHILD_NWK)
        );
        // It polls under the address of its entry, and is no new device there
        assert_eq!(children.address(CHILD, &neighbors), Some(CHILD_NWK));
        assert_eq!(children.eui64_for(CHILD_NWK), None);

        let attached = children
            .authenticate(&Authenticated::new(CHILD), CHILD_NWK, &neighbors)
            .unwrap();
        assert_eq!(attached.entry, NeighborEntry::Existing);
    }

    #[test]
    fn a_known_device_may_associate_with_other_capabilities() {
        let (mut children, neighbors) =
            (UnauthenticatedChildren::default(), neighbors_with_child());
        let tunables = Tunables::default();

        // `CHILD` is known as a sleepy end device
        let request = AttachRequest {
            device_type: NwkDeviceType::Router,
            rx_on_when_idle: true,
            ..end_device(CHILD)
        };
        assert_eq!(
            children.attach(
                request,
                UNSECURED_JOIN,
                &neighbors,
                NOW,
                &tunables,
                |_| unreachable!("a known device keeps its address")
            ),
            Ok(CHILD_NWK)
        );

        let attaching = children.attaching_at(CHILD_NWK, &neighbors).unwrap();
        assert_eq!(attaching.entry, NeighborEntry::Existing);
        assert!(attaching.rx_on_when_idle);
    }

    #[test]
    fn the_coordinator_and_our_parent_may_not_associate_with_other_capabilities() {
        const COORDINATOR: Eui64 = Eui64([0xAA; 8]);
        const PARENT: Eui64 = Eui64([0xBB; 8]);

        let mut neighbors = Neighbors::default();
        // Our previous parent stays a neighbor. The entry a link status of the
        // coordinator creates is a router's
        for (eui64, nwk) in [(COORDINATOR, Nwk(0x0000)), (PARENT, Nwk(0x4321))] {
            neighbors.add_parent(eui64, nwk, NwkDeviceType::Router, 255, NOW, ACTIVITY);
        }

        for eui64 in [COORDINATOR, PARENT] {
            assert_eq!(
                UnauthenticatedChildren::default().attach(
                    end_device(eui64),
                    UNSECURED_JOIN,
                    &neighbors,
                    NOW,
                    &Tunables::default(),
                    |_| unreachable!("a known device keeps its address"),
                ),
                Err(AttachRefusal::Mismatch)
            );
        }
    }

    #[test]
    fn children_expire_when_their_security_timer_runs_out() {
        let (mut children, neighbors) = (UnauthenticatedChildren::default(), Neighbors::default());
        let tunables = Tunables::default();
        attach(&mut children, &neighbors, &tunables, 1, Nwk(0x1234), NOW).unwrap();
        attach(&mut children, &neighbors, &tunables, 2, Nwk(0x5678), NOW).unwrap();

        // A relayed frame starts the second child's timer again
        let later = NOW + Duration::from_secs(5);
        children.reset_security_timer(Eui64([2; 8]), later);

        let first_timer = NOW + APS_SECURITY_TIMEOUT;
        assert_eq!(children.next_security_timer(), Some(first_timer));
        assert_eq!(children.expire(NOW + Duration::from_secs(9)), []);

        let expired = children.expire(first_timer);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].eui64, Eui64([1; 8]));
        assert_eq!(
            children.next_security_timer(),
            Some(later + APS_SECURITY_TIMEOUT)
        );
    }
}
