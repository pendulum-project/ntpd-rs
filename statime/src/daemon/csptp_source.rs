use std::{
    future::pending,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use statime_base::{Link, TAI, Timestamp};
use statime_csptp::{ClientRecvResult, ClientSocket, CsptpManager, CsptpSource, InternalState};
use statime_netptp::{NetworkManager, PtpAddressFamily};

use crate::daemon::{spawn::LinkTerminationReason, system::LinkDriverHandle};

use super::system::LinkDriverDescription;

#[derive(Debug, PartialEq, Clone)]
pub struct CsptpSourceConfig {
    pub address: String,
    pub domain: u8,
    pub poll_interval: Duration,
    pub response_interval: Duration,
}

struct SocketWrapper<A: PtpAddressFamily>(
    statime_netptp::ConnectedSocket<A>,
    Arc<Mutex<CsptpDriverState>>,
);

impl<A: PtpAddressFamily> ClientSocket for SocketWrapper<A> {
    type Error = std::io::Error;

    async fn recv(&mut self, buf: &mut [u8]) -> Result<ClientRecvResult, Self::Error> {
        let result = self.0.recv().await?;

        let bytes_read = result.bytes_read.len().min(buf.len());
        buf[..bytes_read].copy_from_slice(&result.bytes_read[..bytes_read]);

        // This unwrap will never fail as the conditions are guaranteed.
        Ok(ClientRecvResult {
            bytes_read,
            timestamp: result.timestamp.map(|ts| ts.as_tai(37)),
        })
    }

    async fn send_event(&mut self, buf: &[u8]) -> Result<Timestamp<TAI>, Self::Error> {
        if let Some(ts) = self.0.send_event(buf).await? {
            let ts = ts.as_tai(37);
            self.1.lock().unwrap().last_request = Some(ts);
            Ok(ts)
        } else {
            Err(std::io::Error::other("missing send timestamp"))
        }
    }
}

#[non_exhaustive]
pub(crate) struct CsptpSourceTask {}

impl CsptpSourceTask {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "False positive on config, it is actually consumed in the move into the tokio spawn"
    )]
    pub fn spawn<
        A: PtpAddressFamily + ToString + Sync + Send,
        Controller: Link + Send + 'static,
    >(
        addr: A,
        config: CsptpSourceConfig,
        controller: Controller,
        manager: &'static CsptpManager<RwLock<InternalState>>,
        network: NetworkManager<A>,
    ) -> (
        Box<dyn LinkDriverHandle>,
        tokio::task::JoinHandle<LinkTerminationReason>,
    ) {
        let state: Arc<Mutex<CsptpDriverState>> = Arc::default();
        let handle = Box::new(CsptpDriverHandle {
            state: state.clone(),
            name: config.address.clone(),
            request_interval: config.poll_interval,
            network_address: addr.to_string(),
        });
        (
            handle,
            tokio::spawn(async move {
                let interface = network.open_general();
                let mut source = CsptpSource::new(
                    controller.id(),
                    statime_csptp::CsptpSourceConfig {
                        poll_interval: config.poll_interval,
                        response_interval: config.response_interval,
                        domain: config.domain,
                    },
                    manager,
                    controller,
                );

                if let Err(e) = source
                    .run(
                        pending(),
                        move || {
                            Ok::<_, Controller::Error>(SocketWrapper(
                                interface.connected_socket(None, addr),
                                state.clone(),
                            ))
                        },
                        |duration| tokio::time::sleep(duration),
                        rand::thread_rng,
                    )
                    .await
                {
                    LinkTerminationReason::Failed
                } else {
                    LinkTerminationReason::MustDemobilize
                }
            }),
        )
    }
}

#[derive(Default)]
struct CsptpDriverState {
    last_request: Option<Timestamp<TAI>>,
}

struct CsptpDriverHandle {
    state: Arc<Mutex<CsptpDriverState>>,
    name: String,
    request_interval: Duration,
    network_address: String,
}

impl LinkDriverHandle for CsptpDriverHandle {
    fn description(&self) -> LinkDriverDescription {
        let state = self.state.lock().unwrap();
        LinkDriverDescription {
            name: self.name.clone().into(),
            network_address: Some(self.network_address.clone().into()),
            last_request: state.last_request,
            request_interval: Some(self.request_interval),
        }
    }
}
