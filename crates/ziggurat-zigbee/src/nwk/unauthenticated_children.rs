//! Unauthenticated children (spec 3.6.1.4.1.1): devices that attached to us without the
//! network key.
//!
//! They attached by association or a trust center rejoin, and anyone can send those
//! requests. Nothing about such a device is trusted until it sends a frame secured with
//! the network key (spec 4.3.1.2 step 8). Until then it waits here, apart from the
//! neighbor table and the address map, and is deleted when its SecurityTimer runs out.

use alloc::vec::Vec;

use ziggurat_ieee_802154::types::{Eui64, Nwk};

use crate::Instant;
use crate::aps::frame::ApsUpdateDeviceStatus;
use crate::constants::APS_SECURITY_TIMEOUT;
use crate::flat_map::FlatMap;
use crate::nwk::neighbors::ChildDescriptor;
use crate::nwk::security::Authenticated;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnauthenticatedChild {
    /// The neighbor table entry it gets once authenticated
    pub child: ChildDescriptor,
    /// How it attached, as reported to the trust center: `StandardDeviceUnsecuredJoin`
    /// or `StandardDeviceTrustCenterRejoin`
    pub status: ApsUpdateDeviceStatus,
    /// When the spec's SecurityTimer reaches zero and the child is deleted
    pub security_timer: Instant,
}

/// The table is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

#[derive(Debug, Default)]
pub struct UnauthenticatedChildren {
    children: FlatMap<Eui64, UnauthenticatedChild>,
}

impl UnauthenticatedChildren {
    /// Add a child, with its SecurityTimer set to apsSecurityTimeOutPeriod (spec
    /// 3.6.1.4.1.1). It replaces an earlier entry of the same device. A new device is
    /// refused once the table holds `capacity` children.
    pub fn insert(
        &mut self,
        child: ChildDescriptor,
        status: ApsUpdateDeviceStatus,
        now: Instant,
        capacity: usize,
    ) -> Result<(), Full> {
        let eui64 = child.eui64;
        if !self.children.contains_key(&eui64) && self.children.len() >= capacity {
            return Err(Full);
        }

        self.children.insert(
            eui64,
            UnauthenticatedChild {
                child,
                status,
                security_timer: now + APS_SECURITY_TIMEOUT,
            },
        );
        Ok(())
    }

    pub fn child(&self, eui64: Eui64) -> Option<&UnauthenticatedChild> {
        self.children.get(&eui64)
    }

    /// The child we gave `nwk`.
    pub fn eui64_for(&self, nwk: Nwk) -> Option<Eui64> {
        self.children
            .values()
            .find(|entry| entry.child.network_address == nwk)
            .map(|entry| entry.child.eui64)
    }

    /// The child we gave `nwk`, if it sleeps: its frames wait for its poll.
    pub fn sleepy_eui64(&self, nwk: Nwk) -> Option<Eui64> {
        self.children
            .values()
            .find(|entry| entry.child.network_address == nwk && !entry.child.rx_on_when_idle)
            .map(|entry| entry.child.eui64)
    }

    pub fn has_network_address(&self, nwk: Nwk) -> bool {
        self.eui64_for(nwk).is_some()
    }

    /// Spec 3.6.1.4.1.1: a frame we relay to the child shows that its authorization
    /// goes on, so its SecurityTimer starts again.
    pub fn reset_security_timer(&mut self, eui64: Eui64, now: Instant) {
        if let Some(entry) = self.children.get_mut(&eui64) {
            entry.security_timer = now + APS_SECURITY_TIMEOUT;
        }
    }

    pub fn remove(&mut self, eui64: Eui64) -> Option<UnauthenticatedChild> {
        self.children.remove(&eui64)
    }

    /// Spec 4.3.1.2 step 8: the child that secured the frame `authenticated` proves,
    /// sent from `source`, is authenticated. It leaves the table to join the neighbor
    /// table. The frame must come from the address we gave it.
    pub fn authenticate(
        &mut self,
        authenticated: &Authenticated,
        source: Nwk,
    ) -> Option<UnauthenticatedChild> {
        let eui64 = authenticated.sender();
        if self.children.get(&eui64)?.child.network_address != source {
            return None;
        }

        self.children.remove(&eui64)
    }

    /// Delete the children whose SecurityTimer reached zero.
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
    use crate::nwk::NwkDeviceType;

    const NOW: Instant = Instant::from_micros(0);
    const CAPACITY: usize = 4;

    fn insert(
        children: &mut UnauthenticatedChildren,
        id: u8,
        network_address: Nwk,
        now: Instant,
    ) -> Result<(), Full> {
        children.insert(
            ChildDescriptor {
                eui64: Eui64([id; 8]),
                network_address,
                device_type: NwkDeviceType::EndDevice,
                rx_on_when_idle: false,
                device_timeout: Some(Duration::from_secs(60)),
            },
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
            now,
            CAPACITY,
        )
    }

    #[test]
    fn a_full_table_refuses_new_devices_but_not_known_ones() {
        let mut children = UnauthenticatedChildren::default();
        for id in 0..4 {
            insert(&mut children, id, Nwk(0x1000 + u16::from(id)), NOW).unwrap();
        }

        assert_eq!(insert(&mut children, 0xEE, Nwk(0x2000), NOW), Err(Full));

        // A device retrying its request takes its own entry
        assert_eq!(insert(&mut children, 0, Nwk(0x3000), NOW), Ok(()));
        assert_eq!(children.eui64_for(Nwk(0x3000)), Some(Eui64([0; 8])));
        assert!(!children.has_network_address(Nwk(0x1000)));
    }

    #[test]
    fn only_the_child_itself_is_authenticated() {
        let mut children = UnauthenticatedChildren::default();
        insert(&mut children, 1, Nwk(0x1234), NOW).unwrap();

        // Another device's frame proves nothing about the child
        assert_eq!(
            children.authenticate(&Authenticated::new(Eui64([2; 8])), Nwk(0x1234)),
            None
        );
        // Nor does its own frame from another address
        assert_eq!(
            children.authenticate(&Authenticated::new(Eui64([1; 8])), Nwk(0x4321)),
            None
        );

        let child = children
            .authenticate(&Authenticated::new(Eui64([1; 8])), Nwk(0x1234))
            .unwrap();
        assert_eq!(child.child.eui64, Eui64([1; 8]));
        assert_eq!(children.child(Eui64([1; 8])), None);
    }

    #[test]
    fn children_expire_when_their_security_timer_runs_out() {
        let mut children = UnauthenticatedChildren::default();
        insert(&mut children, 1, Nwk(0x1234), NOW).unwrap();
        insert(&mut children, 2, Nwk(0x5678), NOW).unwrap();

        // A relayed frame starts the second child's timer again
        let later = NOW + Duration::from_secs(5);
        children.reset_security_timer(Eui64([2; 8]), later);

        let first_timer = NOW + APS_SECURITY_TIMEOUT;
        assert_eq!(children.next_security_timer(), Some(first_timer));
        assert_eq!(children.expire(NOW + Duration::from_secs(9)), []);

        let expired = children.expire(first_timer);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].child.eui64, Eui64([1; 8]));
        assert_eq!(
            children.next_security_timer(),
            Some(later + APS_SECURITY_TIMEOUT)
        );
    }
}
