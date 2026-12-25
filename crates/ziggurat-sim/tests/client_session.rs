//! A client session over the wire protocol. The bytes are written out by hand, as the
//! clients that have their own encoder see them.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use ziggurat_driver::zigbee_stack::{ApsAck, RouteDirective, TxPriority, ZigbeeNotification};
use ziggurat_driver::ziggurat_ieee_802154::types::Nwk;
use ziggurat_protocol::dispatch::{Closed, Frames, Requests, Server};
use ziggurat_runtime::runtime::Runtime;
use ziggurat_runtime::sync::{Mutex, Notify};
use ziggurat_sim::network::CREDENTIALS;
use ziggurat_sim::topology::Params;
use ziggurat_sim::{Network, Sim, SimRuntime, executor, init_logging};

const SEED: u64 = 1;
const RSSI: f64 = -60.0;
const ROUTER: Nwk = Nwk(0x0001);
const WARMUP: Duration = Duration::from_secs(60);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

// Frame types, the two lowest bits of a header's second byte
const RESPONSE: u8 = 1;
const NOTIFICATION: u8 = 3;

// Requests
const GET_NETWORK_INFO: u8 = 0x20;
const SEND_UNICAST: u8 = 0x30;
const FACTORY_RESET: u8 = 0x44;
const START_NETWORK: u8 = 0x16;

// Notifications
const HELLO: u8 = 0x00;
const RECEIVED_APS: u8 = 0x10;
const SEND_CONFIRM: u8 = 0x11;
const APS_ACK_CONFIRM: u8 = 0x12;

/// A queue of frames in one direction.
#[derive(Clone, Default)]
struct Pipe(Arc<(Mutex<Vec<Vec<u8>>>, Notify)>);

impl Pipe {
    fn push(&self, frame: Vec<u8>) {
        self.0.0.lock().push(frame);
        self.0.1.notify_one();
    }

    /// Take the first frame `matches` accepts, waiting for one.
    async fn take(&self, matches: impl Fn(&[u8]) -> bool + Send) -> Vec<u8> {
        loop {
            {
                let mut frames = self.0.0.lock();
                if let Some(index) = frames.iter().position(|frame| matches(frame)) {
                    return frames.remove(index);
                }
            }
            self.0.1.notified().await;
        }
    }
}

impl Requests for Pipe {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        Some(self.take(|_| true).await)
    }
}

impl Frames for Pipe {
    fn send(&mut self, frame: Vec<u8>) -> impl Future<Output = Result<(), Closed>> + Send {
        self.push(frame);
        std::future::ready(Ok(()))
    }
}

struct Client {
    requests: Pipe,
    frames: Pipe,
    next_id: u16,
}

impl Client {
    /// The payload of the next frame with this header.
    async fn frame(&self, command: u8, frame_type: u8, id: u16) -> Vec<u8> {
        let [low, high] = (id << 2 | u16::from(frame_type)).to_le_bytes();
        let header = [command, low, high];
        let taken = self.frames.take(|frame| frame.starts_with(&header));

        SimRuntime::timeout(REPLY_TIMEOUT, taken)
            .await
            .unwrap_or_else(|_| panic!("no frame {header:02x?}"))[3..]
            .to_vec()
    }

    /// Send a request and return its id and its reply, which starts with the status.
    async fn request(&mut self, command: u8, payload: &[u8]) -> (u16, Vec<u8>) {
        self.next_id += 1;
        let id = self.next_id;
        let [low, high] = (id << 2).to_le_bytes();

        self.requests
            .push([&[command, low, high], payload].concat());
        (id, self.frame(command, RESPONSE, id).await)
    }
}

#[test]
fn test_client_session() {
    init_logging();

    Sim::new(SEED).block_on(async {
        let mut network = Network::new(Params::default());
        let nodes = [
            network.add_unjoined("coordinator"),
            network.add_router("router", ROUTER),
        ];
        network.medium.change_topology(|topology| {
            topology.link_all(&nodes, RSSI);
        });
        network.start().await;
        let (coordinator, router) = (&network[nodes[0]], &network[nodes[1]]);

        let mut client = Client {
            requests: Pipe::default(),
            frames: Pipe::default(),
            next_id: 0x0123,
        };
        let server = Server::new(coordinator.ziggurat.clone(), "sim", None);
        let (requests, mut frames) = (client.requests.clone(), client.frames.clone());
        executor::spawn(async move { server.serve(requests, &mut frames).await });

        // Protocol version 2, no network
        assert_eq!(client.frame(HELLO, NOTIFICATION, 0).await, [2, 0]);

        let pan_id = [0x2B, 0x1A];
        let extended_pan_id = [0x5A, 0x16, 0x6E, 0x12, 0x00, 0x00, 0x00, 0xDD];
        let nwk_address = [0x00, 0x00];
        let ieee_address = coordinator.eui64.0;
        let network_key = [1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 13];
        let tc_link_key = *b"ZigBeeAlliance09";
        let nwk_counter = [0x00, 0x10, 0x00, 0x00];
        let aps_counter = [0x00, 0x20, 0x00, 0x00];
        let channel_mask = [0x00, 0x80, 0x10, 0x00];

        let setup: [(u8, &[u8]); 17] = [
            (FACTORY_RESET, &[]),
            (0x45, &[0]), // Coordinator
            (0x46, &[0]), // Depth
            (0x47, &pan_id),
            (0x48, &extended_pan_id),
            (0x49, &nwk_address),
            (0x4A, &ieee_address),
            (0x4B, &[&network_key[..], &[0]].concat()),
            (0x4C, &tc_link_key),
            (0x54, &ieee_address), // Trust center
            (0x35, &[15]),         // Channel
            (0x36, &[7]),          // Update ID
            (0x3D, &[3]),          // Transmit power
            (0x3C, &[1]),          // Concentrator
            (0x4E, &nwk_counter),
            (0x4F, &aps_counter),
            (0x51, &channel_mask),
        ];
        for (command, payload) in setup {
            let (_, reply) = client.request(command, payload).await;
            assert_eq!(reply, [0], "request {command:#04x}");
        }
        assert_eq!(client.request(START_NETWORK, &[]).await.1, [0]);
        SimRuntime::sleep(WARMUP).await;

        // The network info would return reversed addresses as they were sent, so check
        // what the stack made of them
        let stack = coordinator.stack();
        assert_eq!(stack.state.ieee_address, coordinator.eui64);
        assert_eq!(
            stack.state.core.lock().nib.extended_pan_id,
            CREDENTIALS.extended_pan_id
        );

        let (_, info) = client.request(GET_NETWORK_INFO, &[]).await;
        let sent_counter = u32::from_le_bytes(info[40..44].try_into().unwrap());
        assert!(sent_counter > 0x1000, "{sent_counter:#x}");
        let expected = [
            &[0, 15, 7][..],
            &pan_id,
            &extended_pan_id,
            &nwk_address,
            &ieee_address,
            &network_key,
            &[0],
            &info[40..44], // The NWK frame counter, checked above
            &tc_link_key,
            &[0; 18], // No TCLK seed
            &[3],     // Transmit power
            &aps_counter,
            &[0, 0, 1, 0, 0], // No keys, started, coordinator at depth 0
            &ieee_address,
            &[0, 0], // Network manager
            &channel_mask,
            &[1],
        ]
        .concat();
        assert_eq!(info, expected);

        // From endpoint 2 to the router's endpoint 1 with an APS ack, radius 7, any route
        let unicast = [
            &[0x02, 0x01, 0x00][..],
            &[0; 8],
            &[0x04, 0x01, 0x06, 0x00, 2, 1, 0, 7, 0, 0],
            &[3, 0, 0x01, 0x42, 0x02],
        ]
        .concat();
        let (id, reply) = client.request(SEND_UNICAST, &unicast).await;
        assert_eq!((reply.len(), reply[0]), (2, 0));
        assert_eq!(client.frame(SEND_CONFIRM, NOTIFICATION, id).await, [0]);
        assert_eq!(client.frame(APS_ACK_CONFIRM, NOTIFICATION, id).await, [0]);
        let arrived = || {
            let received = router.notification(|notification| {
                matches!(
                    notification,
                    ZigbeeNotification::ReceivedApsCommand {
                        source: Nwk(0x0000),
                        profile_id: 0x0104,
                        cluster_id: 0x0006,
                        src_ep: 2,
                        dst_ep: 1,
                        data,
                        ..
                    } if *data == [0x01, 0x42, 0x02]
                )
            });
            SimRuntime::timeout(REPLY_TIMEOUT, received)
        };
        arrived()
            .await
            .expect("the router did not receive the packet as sent");

        // A retry with the APS counter from the reply is acked, but a duplicate
        let mut retry = unicast;
        retry[0] |= 0x10;
        retry[17] = reply[1];
        let (id, retry_reply) = client.request(SEND_UNICAST, &retry).await;
        assert_eq!(retry_reply, reply);
        assert_eq!(client.frame(APS_ACK_CONFIRM, NOTIFICATION, id).await, [0]);
        assert!(arrived().await.is_err());

        router
            .stack()
            .send_aps_unicast(
                Nwk(0x0000),
                0x0104,
                0x0402,
                2,
                1,
                ApsAck::None,
                None,
                0,
                vec![0xAB, 0xCD],
                None,
                false,
                TxPriority::UserNormal,
                RouteDirective::StackDecides,
            )
            .unwrap();
        // The router's own ZDP frames reach the client too
        let received = loop {
            let frame = client.frame(RECEIVED_APS, NOTIFICATION, 0).await;
            if frame[9..11] == [0x02, 0x04] {
                break frame;
            }
        };
        let reported = coordinator
            .notification(|notification| {
                matches!(
                    notification,
                    ZigbeeNotification::ReceivedApsCommand {
                        cluster_id: 0x0402,
                        ..
                    }
                )
            })
            .await;
        let ZigbeeNotification::ReceivedApsCommand { lqi, rssi, .. } = reported else {
            unreachable!();
        };
        assert!((-65..=-55).contains(&rssi), "RSSI {rssi}");
        assert_eq!(
            received,
            [
                &[0x01, 0x00, 0x00, 0x00, 0, 0, 0][..], // Router to us, no group
                &[0x04, 0x01, 0x02, 0x04, 2, 1],
                &[lqi, rssi.cast_unsigned()],
                &[2, 0, 0xAB, 0xCD],
            ]
            .concat()
        );
    });
}
