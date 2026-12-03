use std::{future::pending, sync::RwLock};

use statime_csptp::{CsptpManager, InternalState, ServerRecvResult, ServerSocket, serve};
use statime_netptp::{NetworkManager, OpenSocket, PtpAddressFamily};
use tokio::task::JoinHandle;

use crate::daemon::system::ServerHandle;

use super::observer::ObservableServerState;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsptpServerConfig {}

struct ServerSocketWrapper<A: PtpAddressFamily>(OpenSocket<A>);

struct CsptpServerHandle {}

impl ServerHandle for CsptpServerHandle {
    fn observe(&self) -> ObservableServerState {
        ObservableServerState::Csptp {}
    }
}

impl<A: PtpAddressFamily> ServerSocket for ServerSocketWrapper<A> {
    type Addr = A;

    type Error = std::io::Error;

    async fn recv(
        &mut self,
        buf: &mut [u8],
    ) -> Result<statime_csptp::ServerRecvResult<Self::Addr>, Self::Error> {
        loop {
            let result = self.0.recv().await?;

            if let Some(ts) = result.timestamp {
                let bytes_read = result.bytes_read.len().min(buf.len());
                buf[..bytes_read].copy_from_slice(&result.bytes_read[..bytes_read]);
                break Ok(ServerRecvResult {
                    bytes_read,
                    remote_addr: result.remote_addr,
                    local_addr: result.local_addr,
                    timestamp: ts.as_tai(37).try_into().map_err(std::io::Error::other)?,
                });
            }
        }
    }

    async fn send_event(
        &mut self,
        buf: &[u8],
        from: Self::Addr,
        to: Self::Addr,
    ) -> Result<statime_wire::Timestamp, Self::Error> {
        if let Some(ts) = self.0.send_event(buf, Some(from), to).await? {
            ts.as_tai(37).try_into().map_err(std::io::Error::other)
        } else {
            Err(std::io::Error::other("missing send timestamp"))
        }
    }

    async fn send_general(
        &mut self,
        buf: &[u8],
        from: Self::Addr,
        to: Self::Addr,
    ) -> Result<(), Self::Error> {
        self.0.send_general(buf, Some(from), to).await
    }
}

#[non_exhaustive]
pub(crate) struct CsptpServerTask {}

impl CsptpServerTask {
    pub(crate) fn spawn<A: PtpAddressFamily>(
        csptp_manager: &'static CsptpManager<RwLock<InternalState>>,
        network: NetworkManager<A>,
        _config: CsptpServerConfig,
    ) -> (Box<dyn ServerHandle>, JoinHandle<()>) {
        (
            Box::new(CsptpServerHandle {}),
            tokio::spawn(async move {
                let interface = network.open_general();
                let socket = interface.listen_socket();
                tracing::warn!("Spawned server");
                serve(ServerSocketWrapper(socket), pending(), csptp_manager).await;
            }),
        )
    }
}
