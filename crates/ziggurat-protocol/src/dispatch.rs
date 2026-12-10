//! The request server: one session per connection, all on one shared [`Ziggurat`].
//!
//! A session routes its client's requests to Ziggurat, and writes the replies, streamed
//! events, send confirmations, captured packets and network events back to the client.
//!
//! A transport turns each connection into [`Requests`] and [`Frames`] and runs
//! [`Server::serve`] on them.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{pending, Future};
use core::pin::pin;
use core::time::Duration;

use futures::future::{join, join3, select, Either};
use ziggurat_driver::runtime::Runtime;
use ziggurat_driver::sync::{Mutex, Notify};
use ziggurat_driver::zigbee_stack::{
    Nvram, Persisted, SendHandle, ShutDown, StackError, ZigbeeStack, MAX_DEPTH,
};
use ziggurat_driver::ziggurat::{
    Busy, CaptureError, StartError, SteerError, Subscription, Ziggurat,
};
use ziggurat_driver::ziggurat_nwk_join::discovery::SCAN_DURATIONS;
use ziggurat_driver::ziggurat_nwk_join::{ChannelMask, SteeringConfig};
use ziggurat_phy::{RadioPhy, Receiver, RxFrame, SecondaryPhy};

use crate::bridge;
use crate::outbound::Outbound;
use crate::send_tracker::{ConfirmKind, SendTracker};
use crate::version_string;
use crate::wire::{
    CapturedPacketPayload, ChannelPayload, ConfigurePayload, EnergyResultPayload, Error, Event,
    FirmwareInfoPayload, FrameType, Header, HelloPayload, HwAddressPayload, LastResetPayload,
    Notification, NwkUpdateIdPayload, PermitJoinsPayload, ProvisionalKeyPayload, Request,
    RequestCommand, RequestId, ResetPayload, Response, ScanCountPayload, ScanRequestPayload,
    Status, SteerPayload, TxPowerPayload, PROTOCOL_VERSION,
};

/// Where a session's requests come from, one frame each.
pub trait Requests: Send {
    /// The next request, or `None` once the client is gone.
    fn recv(&mut self) -> impl Future<Output = Option<Vec<u8>>> + Send;
}

/// Where a session's frames go.
pub trait Frames: Send {
    /// Write one frame. An error means the client is gone.
    fn send(&mut self, frame: Vec<u8>) -> impl Future<Output = Result<(), Closed>> + Send;
}

/// The client is gone.
#[derive(Debug)]
pub struct Closed;

/// Serves any number of sessions on one `Ziggurat`.
pub struct Server<P: RadioPhy, S: SecondaryPhy, R: Runtime, N: Nvram> {
    ziggurat: Arc<Ziggurat<P, S, R, N>>,
    /// The platform field of the version string, e.g. `EFR32`.
    platform_info: &'static str,
    /// Reboots the board on a hard reset. Without one, a hard reset resets the radio.
    reboot: Option<fn() -> !>,
    /// The previous reset's diagnostic, for the first session only.
    last_reset: Mutex<Option<Vec<u8>>>,
}

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime<Spawner: Clone>, N: Nvram + 'static>
    Server<P, S, R, N>
{
    pub const fn new(
        ziggurat: Arc<Ziggurat<P, S, R, N>>,
        platform_info: &'static str,
        reboot: Option<fn() -> !>,
    ) -> Self {
        Self {
            ziggurat,
            platform_info,
            reboot,
            last_reset: Mutex::new(None),
        }
    }

    /// Report an abnormal previous reset (a fault or a panic) to the first session,
    /// after its hello. The message is truncated so the frame always fits.
    pub fn set_last_reset(&self, message: &str) {
        let message = &message.as_bytes()[..message.len().min(255)];
        *self.last_reset.lock() = Notification::LastReset(LastResetPayload {
            message: message.to_vec(),
        })
        .frame();
    }

    /// The `hello` notification, saying whether a network runs.
    fn hello(&self) -> Vec<u8> {
        Notification::Hello(HelloPayload {
            protocol_version: PROTOCOL_VERSION,
            configured: self.ziggurat.stack().is_some(),
        })
        .frame()
        .expect("a hello always fits")
    }

    /// Run one session until its client is gone. Requests are handled in order. Once
    /// `requests` ends, the frames already queued are written before this returns. Once
    /// a write fails, the request in progress still runs to its end.
    pub async fn serve(&self, mut requests: impl Requests, frames: &mut impl Frames) {
        let session = Session {
            server: self,
            outbound: Outbound::new(),
            sends: Mutex::new(SendTracker::new(Arc::new(Notify::new()))),
            capture_change: Mutex::new(None),
            capture_changed: Notify::new(),
            client_gone: Notify::new(),
        };
        // Subscribed before the hello, so no network event falls between the two
        let notifications = self.ziggurat.notifications();

        session.outbound.send(self.hello()).await;
        let last_reset = self.last_reset.lock().take();
        if let Some(frame) = last_reset {
            session.outbound.send(frame).await;
        }

        let handle_requests = async {
            loop {
                // A failed write wins over the requests already buffered
                let next = match select(pin!(session.client_gone.notified()), pin!(requests.recv()))
                    .await
                {
                    Either::Left(((), _)) => None,
                    Either::Right((request, _)) => request,
                };
                let Some(request) = next else {
                    break;
                };
                session.handle_frame(&request).await;
            }

            // `write_frames` takes what is queued, then the session ends
            session.outbound.close();
        };
        let forwarders = join3(
            session.forward_confirmations(),
            session.forward_notifications(notifications),
            session.forward_captures(),
        );

        // The forwarders never end
        select(
            pin!(join(handle_requests, session.write_frames(frames))),
            pin!(forwarders),
        )
        .await;
    }
}

/// A change to the session's packet capture, made by a request.
enum CaptureChange<C> {
    Start(RequestId, C),
    Stop,
}

/// What one connection owns, for as long as it is served.
struct Session<'a, P: RadioPhy, S: SecondaryPhy, R: Runtime, N: Nvram> {
    server: &'a Server<P, S, R, N>,
    /// Every frame bound for the client, in the order it is written.
    outbound: Outbound,
    /// The sends of this session, by its request IDs. Its wake says a send resolved.
    sends: Mutex<SendTracker>,
    /// Set after the reply of the request that made the change.
    capture_change: Mutex<Option<CaptureChange<P::RxStream>>>,
    capture_changed: Notify,
    /// A write failed: take no more requests.
    client_gone: Notify,
}

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime<Spawner: Clone>, N: Nvram + 'static>
    Session<'_, P, S, R, N>
{
    fn ziggurat(&self) -> &Ziggurat<P, S, R, N> {
        &self.server.ziggurat
    }

    /// Write the queued frames to the client. Once a write fails, drop them instead, so
    /// the request in progress never waits for room. Returns once the queue is closed
    /// and empty.
    async fn write_frames(&self, frames: &mut impl Frames) {
        while let Some(frame) = self.outbound.recv().await {
            if frames.send(frame).await.is_err() {
                self.client_gone.notify_one();
                while self.outbound.recv().await.is_some() {}
                return;
            }
        }
    }

    /// Queue a confirmation for each tracked send that resolved.
    async fn forward_confirmations(&self) {
        let confirmed = self.sends.lock().wake();
        loop {
            confirmed.notified().await;

            let confirms: Vec<Vec<u8>> = {
                let mut sends = self.sends.lock();
                core::iter::from_fn(|| sends.next_confirm())
                    .filter_map(|confirm| confirm.frame())
                    .collect()
            };
            for frame in confirms {
                self.outbound.send(frame).await;
            }
        }
    }

    /// Queue the network events. While the queue is full, the subscription
    /// drops the oldest events.
    async fn forward_notifications(&self, mut notifications: Subscription) {
        loop {
            let event = notifications.recv().await;
            if let Some(frame) = bridge::notification_frame(&event) {
                self.outbound.send(frame).await;
            }
        }
    }

    /// Queue the packets of this session's capture. While the queue is full, the
    /// radio drops the frames the capture has not read.
    async fn forward_captures(&self) {
        let mut capture: Option<(RequestId, P::RxStream)> = None;
        loop {
            // A replaced capture's stream is dropped here, which ends it
            let change = self.capture_change.lock().take();
            match change {
                Some(CaptureChange::Start(request_id, frames)) => {
                    capture = Some((request_id, frames));
                }
                Some(CaptureChange::Stop) => capture = None,
                None => {}
            }

            let frame = {
                let changed = pin!(self.capture_changed.notified());
                let next = pin!(next_captured(&mut capture));
                match select(changed, next).await {
                    // Applied at the top of the loop
                    Either::Left(_) => continue,
                    Either::Right((frame, _)) => frame,
                }
            };

            let (Some(frame), Some((request_id, _))) = (frame, &capture) else {
                // The stream ended
                capture = None;
                continue;
            };
            let event = Event::CapturedPacket(CapturedPacketPayload {
                channel: frame.channel,
                rssi: frame.rssi,
                lqi: frame.lqi,
                psdu: frame.psdu.to_vec(),
            });
            if let Some(frame) = event.frame(*request_id) {
                self.outbound.send(frame).await;
            }
        }
    }

    /// Handle one inbound frame; every path queues exactly one response or error,
    /// preceded by any streamed events.
    async fn handle_frame(&self, bytes: &[u8]) {
        let Some((header, consumed)) = Header::parse(bytes) else {
            tracing::warn!("Inbound frame is shorter than a header");
            return;
        };
        let payload = &bytes[consumed..];
        let request_id = header.request_id;

        if header.frame_type != FrameType::Request {
            tracing::warn!("Inbound frame is not a request");
            self.send_frame(Error::from(Status::InvalidRequest).frame(header.command, request_id))
                .await;
            return;
        }

        let request = RequestCommand::try_from(header.command)
            .map_err(|_| Error::from(Status::UnknownCommand))
            .and_then(|command| Request::parse(command, payload));

        let mut capture_change = None;
        let reply = match request {
            Ok(request) => {
                self.dispatch(request_id, request, &mut capture_change)
                    .await
            }
            Err(e) => Err(e),
        };

        let frame = match reply {
            Ok(response) => response.frame(header.command, request_id),
            Err(e) => e.frame(header.command, request_id),
        };
        self.send_frame(frame).await;

        // Captured packets follow the reply
        if let Some(change) = capture_change {
            *self.capture_change.lock() = Some(change);
            self.capture_changed.notify_one();
        }
    }

    async fn dispatch(
        &self,
        request_id: RequestId,
        request: Request,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        match request {
            Request::Reset(payload) => self.handle_reset(payload, capture_change).await,
            Request::GetFirmwareInfo => Ok(Response::FirmwareInfo(FirmwareInfoPayload {
                protocol_version: PROTOCOL_VERSION,
                version: version_string(self.server.platform_info).into_bytes(),
            })),
            Request::GetHwAddress => match self.ziggurat().hw_eui64().await {
                Ok(ieee) => Ok(Response::HwAddress(HwAddressPayload { ieee })),
                Err(e) => {
                    tracing::warn!("Failed to read the hardware address: {e}");
                    Err(Status::RadioError.into())
                }
            },
            Request::Shutdown => self.handle_shutdown(capture_change).await,
            Request::Leave => self.handle_leave(capture_change).await,
            #[allow(deprecated)]
            Request::Configure(payload) => self.handle_configure(payload, capture_change).await,
            Request::FactoryReset => self.handle_factory_reset(capture_change).await,
            Request::SetRole(payload) => {
                self.write(Persisted::DeviceType(bridge::node_role(payload.role)))
                    .await
            }
            Request::SetDepth(payload) => {
                // A deeper network than the stack profile allows cannot start
                if payload.depth > MAX_DEPTH {
                    return Err(Status::InvalidRequest.into());
                }
                self.write(Persisted::Depth(payload.depth)).await
            }
            Request::SetPanId(payload) => self.write(Persisted::PanId(payload.pan_id)).await,
            Request::SetExtendedPanId(payload) => {
                self.write(Persisted::ExtendedPanId(payload.extended_pan_id))
                    .await
            }
            Request::SetNwkAddress(payload) => {
                self.write(Persisted::NwkAddress(payload.nwk_address)).await
            }
            Request::SetIeeeAddress(payload) => {
                self.write(Persisted::IeeeAddress(payload.ieee_address))
                    .await
            }
            Request::SetNetworkKey(payload) => {
                self.write(Persisted::NetworkKey {
                    key: payload.key,
                    seq: payload.seq,
                })
                .await
            }
            Request::SetTcLinkKey(payload) => self.write(Persisted::TcLinkKey(payload.key)).await,
            Request::SetTclkSeed(payload) => {
                self.write(Persisted::TclkSeed(bridge::tclk_seed(
                    payload.seed,
                    payload.flavor,
                )))
                .await
            }
            Request::SetTrustCenterAddress(payload) => {
                self.write(Persisted::TrustCenterAddress(payload.ieee_address))
                    .await
            }
            Request::SetNwkFrameCounter(payload) => {
                self.write(Persisted::NwkFrameCounter(payload.frame_counter))
                    .await
            }
            Request::SetApsFrameCounter(payload) => {
                self.write(Persisted::ApsFrameCounter(payload.frame_counter))
                    .await
            }
            Request::SetNetworkManager(payload) => {
                self.write(Persisted::NetworkManager(payload.nwk_address))
                    .await
            }
            Request::SetChannelMask(payload) => {
                self.write(Persisted::ChannelMask(payload.channel_mask))
                    .await
            }
            Request::LoadKeyTable(payload) => {
                self.write_state(bridge::key_table_state(payload)).await
            }
            #[allow(deprecated)]
            Request::DeprecatedLoadChildren(payload) => {
                self.write_state(bridge::deprecated_children_state(payload))
                    .await
            }
            Request::LoadChildren(payload) => {
                self.write_state(bridge::children_state(payload)).await
            }
            Request::LoadAddressCache(payload) => {
                self.write_state(bridge::address_cache_state(payload)).await
            }
            Request::LoadRouteTable(payload) => {
                self.write_state(bridge::route_table_state(payload)).await
            }
            Request::LoadSourceRoutes(payload) => {
                self.write_state(bridge::source_routes_state(payload)).await
            }
            Request::StartNetwork => self.handle_start_network().await,
            Request::GetNetworkInfo => Ok(Response::NetworkInfo(bridge::network_info_payload(
                &*self.running()?,
                true,
            ))),
            Request::ScanKeyTable => {
                self.scan_table(request_id, |stack| {
                    bridge::key_entries(stack)
                        .into_iter()
                        .map(Event::KeyEntry)
                        .collect()
                })
                .await
            }
            Request::ScanChildren => {
                self.scan_table(request_id, |stack| {
                    bridge::child_entries(stack)
                        .into_iter()
                        .map(Event::Child)
                        .collect()
                })
                .await
            }
            Request::ScanAddressCache => {
                self.scan_table(request_id, |stack| {
                    bridge::address_entries(stack)
                        .into_iter()
                        .map(Event::Address)
                        .collect()
                })
                .await
            }
            Request::ScanRouteTable => {
                self.scan_table(request_id, |stack| {
                    bridge::route_entries(stack)
                        .into_iter()
                        .map(Event::Route)
                        .collect()
                })
                .await
            }
            Request::SendUnicast(payload) => {
                let ((handle, confirm_kind), result) =
                    bridge::send_unicast(&*self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::SendUnicastResult(result))
            }
            Request::SendBroadcast(payload) => {
                let (handle, confirm_kind) = bridge::send_broadcast(&*self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::SendGroupcast(payload) => {
                let (handle, confirm_kind) = bridge::send_groupcast(&*self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::SendGpdf(payload) => {
                let (handle, confirm_kind) = bridge::send_gpdf(&*self.running()?, payload)?;
                self.track_send(request_id, handle, confirm_kind);
                Ok(Response::Empty)
            }
            Request::PermitJoins(payload) => self.handle_permit_joins(payload),
            Request::SetChannel(payload) => self.handle_set_channel(payload).await,
            Request::SetNwkUpdateId(payload) => self.handle_set_nwk_update_id(payload).await,
            Request::SetProvisionalKey(payload) => self.handle_set_provisional_key(payload),
            Request::EnergyScan(payload) => self.handle_energy_scan(request_id, payload).await,
            Request::NetworkScan(payload) => self.handle_network_scan(request_id, payload).await,
            Request::PacketCapture(payload) => {
                self.handle_packet_capture(request_id, payload, capture_change)
                    .await
            }
            Request::PacketCaptureChannel(payload) => {
                self.handle_packet_capture_channel(payload).await
            }
            Request::SetTunable(payload) => {
                bridge::set_tunable(&*self.running()?, &payload)?;
                Ok(Response::Empty)
            }
            Request::AddEndpoint(payload) => {
                bridge::add_endpoint(&*self.running()?, payload)?;
                Ok(Response::Empty)
            }
            Request::SetManufacturerCodes(payload) => {
                bridge::set_manufacturer_codes(&*self.running()?, payload)?;
                Ok(Response::Empty)
            }
            Request::SetConcentrator(payload) => {
                self.ziggurat().set_concentrator(payload.enabled).await;
                Ok(Response::Empty)
            }
            Request::SetTxPower(payload) => self.handle_set_tx_power(payload).await,
            Request::Steer(payload) => self.handle_steer(payload).await,
            Request::CancelRequest(payload) => {
                let stack = self.running()?;
                let result = bridge::cancel_request(&*stack, &mut self.sends.lock(), &payload);
                Ok(Response::CancelResult(result))
            }
        }
    }

    // -- guards ------------------------------------------------------------------------

    /// The running stack.
    fn running(&self) -> Result<Arc<ZigbeeStack<P, S, R>>, Error> {
        self.ziggurat()
            .stack()
            .ok_or_else(|| Status::NotConfigured.into())
    }

    // -- output ------------------------------------------------------------------------

    /// Begin tracking a send and nudge the pump.
    fn track_send(&self, id: RequestId, handle: SendHandle, confirm_kind: ConfirmKind) {
        let wake = {
            let mut tracker = self.sends.lock();
            tracker.insert(id, handle, confirm_kind);
            tracker.wake()
        };
        wake.notify_one();
    }

    async fn send_frame(&self, frame: Vec<u8>) {
        self.outbound.send(frame).await;
    }

    async fn send_event(&self, request_id: RequestId, event: Event) {
        if let Some(frame) = event.frame(request_id) {
            self.send_frame(frame).await;
        }
    }

    // -- handlers ----------------------------------------------------------------------

    /// Soft reset stops this session's capture. A hard reset then reboots the board,
    /// or resets the radio if the board cannot reboot.
    async fn handle_reset(
        &self,
        request: ResetPayload,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        *capture_change = Some(CaptureChange::Stop);

        if request.hard {
            if let Some(reboot) = self.server.reboot {
                reboot();
            }
            if let Err(e) = self.ziggurat().reset_radio().await {
                tracing::warn!("Hard reset failed: {e}");
                return Err(Status::RadioError.into());
            }
        }

        Ok(Response::Empty)
    }

    /// Tear the stack fully down and stop this session's capture. The stack's tracked
    /// sends settle as cancelled.
    async fn handle_shutdown(
        &self,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        *capture_change = Some(CaptureChange::Stop);

        if let Err(e) = self.ziggurat().shutdown().await {
            tracing::warn!("Failed to clear the frame-pending table: {e}");
            return Err(Status::RadioError.into());
        }

        Ok(Response::Empty)
    }

    /// Leave the network: tell the neighbors, stop it, and erase it from the NVRAM. The
    /// NWK frame counter is kept. This session's capture stops.
    async fn handle_leave(
        &self,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        *capture_change = Some(CaptureChange::Stop);

        if let Err(e) = self.ziggurat().leave().await {
            tracing::warn!("Failed to clear the frame-pending table: {e}");
            return Err(Status::RadioError.into());
        }

        Ok(Response::Empty)
    }

    /// Replace any network, for `start_network`: a `FactoryReset`, then every field and
    /// setting of the new network, stored as their own requests store them. The
    /// neighbors of the old network are not told.
    async fn handle_configure(
        &self,
        request: ConfigurePayload,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        // As for `SetDepth`, checked before the old network is erased
        if request.depth > MAX_DEPTH {
            return Err(Status::InvalidRequest.into());
        }

        self.handle_factory_reset(capture_change).await?;
        self.write_state(bridge::configure_state(&request)).await
    }

    /// Stop any network without telling the neighbors, and erase the NVRAM. This
    /// session's capture stops.
    async fn handle_factory_reset(
        &self,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        *capture_change = Some(CaptureChange::Stop);

        if let Err(e) = self.ziggurat().factory_reset().await {
            tracing::warn!("Failed to clear the frame-pending table: {e}");
            return Err(Status::RadioError.into());
        }

        Ok(Response::Empty)
    }

    /// Store a network's state in the NVRAM, for `start_network`.
    async fn write_state(&self, state: Vec<Persisted>) -> Result<Response, Error> {
        for persisted in state {
            self.write(persisted).await?;
        }

        Ok(Response::Empty)
    }

    /// Store one piece of a network's state in the NVRAM, for `start_network`.
    async fn write(&self, persisted: Persisted) -> Result<Response, Error> {
        self.ziggurat()
            .write(persisted)
            .await
            .map_err(|Busy| Status::AlreadyStarted)?;

        Ok(Response::Empty)
    }

    /// Join a network as a router and start it. The reply is the joined network.
    async fn handle_steer(&self, request: SteerPayload) -> Result<Response, Error> {
        if !SCAN_DURATIONS.contains(&request.scan_duration) {
            return Err(Status::InvalidRequest.into());
        }

        let config = SteeringConfig {
            ieee_address: request.ieee_address,
            tc_link_key: request.tc_link_key,
            extended_pan_id: request
                .has_extended_pan_id
                .then_some(request.extended_pan_id),
            primary_channels: ChannelMask(request.primary_channels),
            secondary_channels: ChannelMask(request.secondary_channels),
            scan_duration: request.scan_duration,
        };

        match self.ziggurat().steer(config).await {
            Ok(stack) => Ok(Response::NetworkInfo(bridge::network_info_payload(
                &stack, true,
            ))),
            Err(SteerError::Busy(Busy)) => Err(Status::AlreadyStarted.into()),
            Err(SteerError::Radio(e)) => {
                tracing::warn!("Steering failed: {e}");
                Err(Status::RadioError.into())
            }
            Err(SteerError::Start(e)) => {
                tracing::warn!("The joined network did not start: {e}");
                Err(Status::NetworkStartFailed.into())
            }
            Err(e @ (SteerError::Steering(_) | SteerError::KeyExchange(_))) => {
                tracing::warn!("Steering failed: {e}");
                Err(Status::JoinFailed.into())
            }
        }
    }

    async fn handle_start_network(&self) -> Result<Response, Error> {
        match self.ziggurat().start().await {
            Ok(_) => Ok(Response::Empty),
            Err(StartError::NoNetwork) => Err(Status::NotConfigured.into()),
            Err(StartError::AlreadyStarted) => Err(Status::AlreadyStarted.into()),
            Err(StartError::Stack(e)) => {
                tracing::warn!("Network start failed: {e}");
                Err(Status::NetworkStartFailed.into())
            }
        }
    }

    /// Stream one table scan: snapshot under the core lock, then stream outside it
    /// (the awaiting sends must not hold the mutex), then respond with the count.
    async fn scan_table(
        &self,
        request_id: RequestId,
        snapshot: impl FnOnce(&ZigbeeStack<P, S, R>) -> Vec<Event> + Send,
    ) -> Result<Response, Error> {
        let stack = self.running()?;

        let events = snapshot(&stack);
        let count = events.len() as u16;
        for event in events {
            self.send_event(request_id, event).await;
        }

        Ok(Response::ScanCount(ScanCountPayload { count }))
    }

    fn handle_permit_joins(&self, request: PermitJoinsPayload) -> Result<Response, Error> {
        let stack = self.running()?;

        stack.permit_joins(u64::from(request.duration), request.accept_direct_joins);
        Ok(Response::Empty)
    }

    async fn handle_set_channel(&self, request: ChannelPayload) -> Result<Response, Error> {
        match self.ziggurat().set_channel(request.channel).await {
            Ok(()) => Ok(Response::Empty),
            Err(StackError::Radio(e)) => {
                tracing::warn!("set_channel failed: {e}");
                Err(Status::RadioError.into())
            }
            Err(StackError::ShutDown(ShutDown)) => Err(Status::NotStarted.into()),
        }
    }

    async fn handle_set_tx_power(&self, request: TxPowerPayload) -> Result<Response, Error> {
        match self.ziggurat().set_tx_power(request.dbm).await {
            Ok(()) => Ok(Response::Empty),
            Err(e) => {
                tracing::warn!("Failed to set the transmit power: {e}");
                Err(Status::RadioError.into())
            }
        }
    }

    async fn handle_set_nwk_update_id(
        &self,
        request: NwkUpdateIdPayload,
    ) -> Result<Response, Error> {
        match self
            .ziggurat()
            .set_nwk_update_id(request.nwk_update_id)
            .await
        {
            Ok(()) => Ok(Response::Empty),
            Err(ShutDown) => Err(Status::NotStarted.into()),
        }
    }

    fn handle_set_provisional_key(
        &self,
        request: ProvisionalKeyPayload,
    ) -> Result<Response, Error> {
        let stack = self.running()?;

        stack.set_provisional_key(request.ieee, request.key);
        Ok(Response::Empty)
    }

    async fn handle_energy_scan(
        &self,
        request_id: RequestId,
        request: ScanRequestPayload,
    ) -> Result<Response, Error> {
        let duration = Duration::from_millis(u64::from(request.duration_per_channel_ms));
        for channel in request.channels {
            match self.ziggurat().energy_scan(channel, duration).await {
                Ok(rssi) => {
                    self.send_event(
                        request_id,
                        Event::EnergyResult(EnergyResultPayload { channel, rssi }),
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!("Energy scan failed: {e}");
                    return Err(Status::ScanFailed.into());
                }
            }
        }

        Ok(Response::Empty)
    }

    async fn handle_network_scan(
        &self,
        request_id: RequestId,
        request: ScanRequestPayload,
    ) -> Result<Response, Error> {
        let stack = self.running()?;

        let Some(_scan) = stack.begin_network_scan() else {
            tracing::warn!("Network scan refused: another scan is running");
            return Err(Status::ScanFailed.into());
        };
        let duration = Duration::from_millis(u64::from(request.duration_per_channel_ms));

        // Stream the beacons while the sweep runs. The drain ends once the sweep has
        // closed the collection window and every beacon is sent.
        let sweep = stack.run_network_scan(&request.channels, duration);
        let drain = async {
            loop {
                let batch = stack.next_scan_beacons().await;
                if batch.is_empty() {
                    break;
                }
                for beacon in batch {
                    self.send_event(request_id, Event::Beacon((&beacon).into()))
                        .await;
                }
            }
        };
        let (result, ()) = join(sweep, drain).await;

        match result {
            Ok(()) => Ok(Response::Empty),
            Err(e) => {
                tracing::warn!("Network scan failed: {e}");
                Err(Status::ScanFailed.into())
            }
        }
    }

    /// Start this session's capture on `channel`, replacing any it has. Captured
    /// packets follow the reply as events.
    async fn handle_packet_capture(
        &self,
        request_id: RequestId,
        request: ChannelPayload,
        capture_change: &mut Option<CaptureChange<P::RxStream>>,
    ) -> Result<Response, Error> {
        match self.ziggurat().capture(request.channel).await {
            Ok(frames) => {
                *capture_change = Some(CaptureChange::Start(request_id, frames));
                Ok(Response::Empty)
            }
            Err(CaptureError::NetworkRunning) => Err(Status::AlreadyStarted.into()),
            Err(CaptureError::Radio(e)) => {
                tracing::warn!("Capture reconfigure failed: {e}");
                Err(Status::RadioError.into())
            }
        }
    }

    async fn handle_packet_capture_channel(
        &self,
        request: ChannelPayload,
    ) -> Result<Response, Error> {
        match self.ziggurat().set_capture_channel(request.channel).await {
            Ok(()) => Ok(Response::Empty),
            Err(CaptureError::NetworkRunning) => Err(Status::AlreadyStarted.into()),
            Err(CaptureError::Radio(e)) => {
                tracing::warn!("Capture reconfigure failed: {e}");
                Err(Status::RadioError.into())
            }
        }
    }
}

/// The next frame of the capture, if there is one. Never ready without one.
async fn next_captured<C: Receiver<RxFrame>>(
    capture: &mut Option<(RequestId, C)>,
) -> Option<RxFrame> {
    match capture {
        Some((_, frames)) => frames.recv().await,
        None => pending().await,
    }
}
