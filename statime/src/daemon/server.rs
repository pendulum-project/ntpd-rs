use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use statime_base::{Clock, TAI};
use statime_ntp::{
    FilterAction, FilterList, KeySet, NtpVersion, Server, ServerReason, ServerResponse,
    ServerStatHandler,
};
use timestamped_socket::socket::{RecvResult, open_ip};
use tokio::task::JoinHandle;
use tracing::{Instrument, Span, debug, instrument, warn};

use crate::daemon::system::ServerHandle;

use super::observer::ObservableServerState;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub denylist: FilterList,
    pub allowlist: FilterList,
    pub rate_limiting_cache_size: usize,
    pub rate_limiting_cutoff: Duration,
    pub require_nts: Option<FilterAction>,
    pub accept_ntp_versions: Vec<NtpVersion>,
    pub network_wait_period: Duration,
}

#[cfg(test)]
impl From<SocketAddr> for ServerConfig {
    fn from(listen: SocketAddr) -> Self {
        ServerConfig {
            listen,
            denylist: FilterList {
                filter: vec![],
                action: statime_ntp::FilterAction::Deny,
            },
            allowlist: FilterList {
                filter: vec!["::/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
                action: statime_ntp::FilterAction::Ignore,
            },
            rate_limiting_cache_size: 0,
            rate_limiting_cutoff: Duration::default(),
            require_nts: None,
            accept_ntp_versions: vec![NtpVersion::V3, NtpVersion::V4],
            network_wait_period: Duration::from_secs(1),
        }
    }
}

impl From<ServerConfig> for statime_ntp::ServerConfig {
    fn from(value: ServerConfig) -> Self {
        statime_ntp::ServerConfig {
            denylist: value.denylist,
            allowlist: value.allowlist,
            rate_limiting_cache_size: value.rate_limiting_cache_size,
            rate_limiting_cutoff: value.rate_limiting_cutoff,
            require_nts: value.require_nts,
            accepted_versions: value.accept_ntp_versions,
        }
    }
}

// Maximum size of udp packet we handle
const MAX_PACKET_SIZE: usize = 1024;

#[derive(Default, Debug, Clone)]
pub struct ServerStats(Arc<ServerStatsData>);

#[derive(Default, Debug)]
struct ServerStatsData {
    received_packets: Counter,
    accepted_packets: Counter,
    denied_packets: Counter,
    ignored_packets: Counter,
    rate_limited_packets: Counter,
    response_send_errors: Counter,
    nts_received_packets: Counter,
    nts_accepted_packets: Counter,
    nts_denied_packets: Counter,
    nts_rate_limited_packets: Counter,
    nts_nak_packets: Counter,
}

impl ServerStatHandler for ServerStats {
    fn register(
        &mut self,
        _version: u8,
        nts: bool,
        reason: ServerReason,
        response: ServerResponse,
    ) {
        self.0.received_packets.inc();

        match (response, reason) {
            (ServerResponse::ProvideTime, _) => self.0.accepted_packets.inc(),
            (ServerResponse::Ignore, ServerReason::RateLimit) => self.0.rate_limited_packets.inc(),
            (ServerResponse::Ignore, _) => self.0.ignored_packets.inc(),
            (ServerResponse::Deny, _) => self.0.denied_packets.inc(),
            (ServerResponse::NTSNak, _) => self.0.nts_nak_packets.inc(),
        }

        if nts {
            self.0.nts_received_packets.inc();
            match (response, reason) {
                (ServerResponse::ProvideTime, _) => self.0.nts_accepted_packets.inc(),
                (ServerResponse::Deny, _) => self.0.nts_denied_packets.inc(),
                (ServerResponse::Ignore, ServerReason::RateLimit) => {
                    self.0.nts_rate_limited_packets.inc();
                }
                _ => { /* counted above */ }
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Counter {
    value: AtomicU64,
}

impl Counter {
    fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
struct NtpServerHandle {
    address: SocketAddr,
    stats: ServerStats,
}

impl ServerHandle for NtpServerHandle {
    fn observe(&self) -> ObservableServerState {
        ObservableServerState::Ntp {
            address: self.address,
            received_packets: self.stats.0.received_packets.get(),
            accepted_packets: self.stats.0.accepted_packets.get(),
            denied_packets: self.stats.0.denied_packets.get(),
            ignored_packets: self.stats.0.ignored_packets.get(),
            rate_limited_packets: self.stats.0.rate_limited_packets.get(),
            response_send_errors: self.stats.0.response_send_errors.get(),
            nts_received_packets: self.stats.0.nts_received_packets.get(),
            nts_accepted_packets: self.stats.0.nts_accepted_packets.get(),
            nts_denied_packets: self.stats.0.nts_denied_packets.get(),
            nts_rate_limited_packets: self.stats.0.nts_rate_limited_packets.get(),
            nts_nak_packets: self.stats.0.nts_nak_packets.get(),
        }
    }
}

pub struct ServerTask<C: 'static + Clock<TAI> + Send> {
    config: ServerConfig,
    keyset: tokio::sync::watch::Receiver<Arc<KeySet>>,
    server: Server<C>,
    stats: ServerStats,
}

impl<C: 'static + Clock<TAI> + Send> ServerTask<C> {
    #[instrument(level = tracing::Level::ERROR, name = "Ntp Server", skip_all, fields(address = debug(config.listen)))]
    pub fn spawn(
        server: Server<C>,
        config: ServerConfig,
        keyset: tokio::sync::watch::Receiver<Arc<KeySet>>,
    ) -> (Box<dyn ServerHandle + 'static>, JoinHandle<()>) {
        let stats = ServerStats::default();
        let handle = Box::new(NtpServerHandle {
            address: config.listen,
            stats: stats.clone(),
        });
        (
            handle,
            tokio::spawn(
                (async move {
                    let mut process = ServerTask {
                        config,
                        keyset,
                        server,
                        stats,
                    };

                    process.serve().await;
                })
                .instrument(Span::current()),
            ),
        )
    }

    async fn serve(&mut self) {
        let mut cur_socket = None;
        loop {
            // open socket if it is not already open
            let socket = if let Some(socket) = &mut cur_socket {
                socket
            } else {
                let new_socket = loop {
                    let socket_res = open_ip(
                        self.config.listen,
                        timestamped_socket::socket::GeneralTimestampMode::SoftwareRecv,
                        false,
                    );

                    match socket_res {
                        Ok(socket) => break socket,
                        Err(error) => {
                            warn!(?error, ?self.config.listen, "Could not open server socket");
                            tokio::time::sleep(self.config.network_wait_period).await;
                        }
                    }
                };

                // system and keyset may now be wildly out of date, ensure they are always updated.
                self.server
                    .update_keyset(self.keyset.borrow_and_update().clone());

                cur_socket.insert(new_socket)
            };

            let mut buf = [0_u8; MAX_PACKET_SIZE];
            tokio::select! {
                recv_res = socket.recv(&mut buf) => {
                    match recv_res {
                        Ok(RecvResult {
                            bytes_read: length,
                            remote_addr: source_addr,
                            local_addr,
                            timestamp_data,
                            ..
                        }) if let Some(timestamp) = timestamp_data.selected_timestamp() => {
                            let mut send_buf = [0u8; MAX_PACKET_SIZE];
                            match self.server.handle(
                                source_addr.ip(),
                                timestamp.as_tai(37),
                                &buf[..length],
                                &mut send_buf[..length],
                                &mut self.stats,
                            ) {
                                statime_ntp::ServerAction::Ignore => { /* explicitly do nothing */ }
                                statime_ntp::ServerAction::Respond { message } => {
                                    if let Err(send_err) =
                                        socket.send_from_to(message, local_addr, source_addr).await
                                    {
                                        self.stats.0.response_send_errors.inc();
                                        debug!(error=?send_err, "Could not send response packet");
                                    }
                                }
                            }
                        }
                        Ok(_) => {
                            debug!("received a packet without a timestamp");
                            self.stats.register(
                                0,
                                false,
                                ServerReason::InternalError,
                                ServerResponse::Ignore,
                            );
                        }
                        Err(receive_error) => {
                            warn!(?receive_error, "could not receive packet");

                            // For a server, we only trigger NetworkGone restarts
                            // on ENETDOWN. ENETUNREACH, EHOSTDOWN and EHOSTUNREACH
                            // do not signal restart-worthy conditions for the a
                            // server (they essentially indicate problems with the
                            // remote network/host, which is not relevant for a server).
                            // Furthermore, they can conceivably be triggered by a
                            // malicious third party, and triggering restart on them
                            // would then result in a denial-of-service.
                            if matches!(receive_error.raw_os_error(), Some(libc::ENETDOWN)) {
                                cur_socket = None;
                            }
                        }
                    }
                },
                _ = self.keyset.changed(), if self.keyset.has_changed().is_ok() => {
                    self.server.update_keyset(self.keyset.borrow_and_update().clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, net::SocketAddr};

    use statime_base::{PollIntervalLimits, Timestamp};
    use statime_ntp::{KeySetProvider, NoCipher, NtpPacket, NtpServerInfo, NtpSnapshot};
    use timestamped_socket::socket::GeneralTimestampMode;

    use crate::test::alloc_port;

    use super::*;

    #[derive(Debug, Clone)]
    struct TestClock {
        time: Timestamp<TAI>,
    }

    impl Clock<TAI> for TestClock {
        fn now(&self) -> Result<Timestamp<TAI>, statime_base::ClockError> {
            Ok(self.time)
        }

        fn set_frequency(&self, _freq: f64) -> Result<Timestamp<TAI>, statime_base::ClockError> {
            unimplemented!()
        }

        fn get_frequency(&self) -> Result<f64, statime_base::ClockError> {
            Ok(0.0)
        }

        fn max_frequency(&self) -> Result<f64, statime_base::ClockError> {
            Ok(500e-6)
        }

        fn step_clock(
            &self,
            _offset: statime_base::Duration,
        ) -> Result<Timestamp<TAI>, statime_base::ClockError> {
            unimplemented!()
        }

        fn error_estimate_update(
            &self,
            _est_error: statime_base::Duration,
            _max_error: statime_base::Duration,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!()
        }

        fn leap_update(
            &self,
            _leap_status: statime_base::LeapStatus,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!()
        }

        fn synchronization_update(
            &self,
            _synchronized: bool,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!()
        }
    }

    fn serialize_packet_unencrypted(send_packet: &NtpPacket) -> Vec<u8> {
        let mut buf = vec![0; MAX_PACKET_SIZE];
        let mut cursor = Cursor::new(buf.as_mut_slice());
        send_packet.serialize(&mut cursor, &NoCipher, None).unwrap();

        let end = cursor.position() as usize;
        buf.truncate(end);
        buf
    }

    #[tokio::test]
    async fn test_server_serves() {
        let port = alloc_port();
        let config = ServerConfig::from(SocketAddr::new("127.0.0.1".parse().unwrap(), port));

        let clock = TestClock {
            time: Timestamp::from_seconds_nanos_since_unix_epoch(0, 1000),
        };

        let server_info = Arc::new(std::sync::RwLock::new(NtpServerInfo {
            ntp_snapshot: NtpSnapshot {
                stratum: 2,
                ..Default::default()
            },
            ..Default::default()
        }));
        let (_, keyset) = tokio::sync::watch::channel(KeySetProvider::new(1).get());

        let server = Server::new_internal(
            config.clone().into(),
            clock,
            server_info,
            keyset.borrow().clone(),
        );

        let (_, join) = ServerTask::spawn(server, config, keyset);

        let socket = open_ip(
            SocketAddr::new("127.0.0.1".parse().unwrap(), alloc_port()),
            GeneralTimestampMode::SoftwareRecv,
            false,
        )
        .unwrap();
        let mut socket = socket
            .connect(SocketAddr::new("127.0.0.1".parse().unwrap(), port))
            .unwrap();
        let (packet, id) = NtpPacket::poll_message(PollIntervalLimits::default().min);

        let serialized = serialize_packet_unencrypted(&packet);
        socket.send(&serialized).await.unwrap();

        let mut buf = [0; 48];
        tokio::time::timeout(Duration::from_millis(10), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let packet = NtpPacket::deserialize(&buf, &NoCipher).unwrap().0;
        assert_ne!(packet.stratum(), 0);
        assert!(packet.valid_server_response(id, false));

        join.abort();
    }
}
