//! With no network running, a radio reset ends no capture and loses no transmit power.

use std::time::Duration;

use ziggurat_driver::zigbee_stack::WELL_KNOWN_LINK_KEY;
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_driver::ziggurat_nwk_join::{ChannelMask, SteeringConfig};
use ziggurat_phy::{RadioPhy, Receiver};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_sim::network::{CHANNEL, SCAN_DURATION};
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
/// Several link status periods, each with a frame from the router and the coordinator
const LISTEN: Duration = Duration::from_secs(60);

#[test]
fn test_capture_goes_on_after_a_radio_reset() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let coordinator = network.add_coordinator("coordinator");
        let router = network.add_router("router", Nwk(0x1234));
        let sniffer = network.add_unjoined("sniffer");
        network.medium.change_topology(|topology| {
            topology.link_all(&[coordinator, router, sniffer], RSSI);
        });
        network.start().await;

        let sniffer = &network[sniffer];
        let mut frames = sniffer
            .act(sniffer.ziggurat.capture(CHANNEL))
            .await
            .unwrap();
        SimRuntime::timeout(LISTEN, frames.recv())
            .await
            .expect("the capture has a frame before the reset");

        sniffer.radio.reset().await.unwrap();
        // Frames received before the reset may still be queued
        while SimRuntime::timeout(Duration::ZERO, frames.recv())
            .await
            .is_ok()
        {}

        SimRuntime::timeout(LISTEN, frames.recv())
            .await
            .expect("the capture has a frame after the reset");
    });
}

#[test]
fn test_join_after_a_radio_reset_sends_at_the_set_power() {
    const POWER: i8 = 20;
    // The two hear each other at 20 dBm, 11 dB above the noise, but not at 0 dBm
    const DISTANCE: f64 = 200.0;

    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params {
            shadowing_db: 0.0,
            ..Params::default()
        });
        let coordinator = network.add_coordinator("coordinator");
        let joiner = network.add_unjoined("joiner");
        network.medium.change_topology(|topology| {
            topology
                .place(coordinator, 0.0, 0.0)
                .place(joiner, DISTANCE, 0.0);
        });
        network.start().await;

        let coordinator = &network[coordinator];
        let joiner = &network[joiner];
        coordinator.ziggurat.set_tx_power(POWER).await.unwrap();
        coordinator.stack().permit_joins(600, true);

        joiner.ziggurat.set_tx_power(POWER).await.unwrap();
        joiner.radio.reset().await.unwrap();

        joiner
            .act(joiner.ziggurat.steer(SteeringConfig {
                ieee_address: joiner.eui64,
                tc_link_key: WELL_KNOWN_LINK_KEY,
                extended_pan_id: None,
                primary_channels: ChannelMask(1 << CHANNEL),
                secondary_channels: ChannelMask(0),
                scan_duration: SCAN_DURATION,
            }))
            .await
            .unwrap();
    });
}
