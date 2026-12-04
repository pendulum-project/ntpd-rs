use core::{future::poll_fn, task::Poll};

use log::{debug, trace};
use statime_wire::Timestamp;

use crate::{
    CsptpManager,
    messages::{CsptpMessage, MAX_MESSAGE_SIZE},
    platform::StateMutex,
};

/// The reason for a given response by the server.
///
/// Used for collecting stats through the [`ServerStatHandler`] trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServerReason {
    /// Packet could not be parsed because it was malformed in some way
    ParseError,
    /// Internal error in the server
    InternalError,
    /// Error sending a message
    SendError,
    /// Configuration was used to decide response
    Policy,
}

/// What response the server actually provided.
///
/// Used for collecting stats through the [`ServerStatHandler`] trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServerResponse {
    /// Did not provide a response packet.
    Ignore,
    /// Sent only the event message but not the follow up with the required time.
    PartialRepsonse,
    /// Accepted packet and provided time to requestor
    ProvideTime,
}

/// Handler for collecting stats on a server.
pub trait ServerStatHandler {
    /// Called by the server handle once per packet
    fn register(&mut self, reason: ServerReason, response: ServerResponse);
}

/// Dummy handler which does nothing.
pub struct DummyStatHandler;

impl ServerStatHandler for DummyStatHandler {
    fn register(&mut self, _reason: ServerReason, _response: ServerResponse) {
        // do nothing
    }
}

/// Serve CSPTP on the provided socket.
///
/// On completion of the shutdown future, this will finish handling the current
/// packet and then exit.
pub async fn serve(
    mut socket: impl ServerSocket,
    shutdown: impl Future<Output = ()>,
    manager: &CsptpManager<impl StateMutex>,
    mut stat_handler: impl ServerStatHandler,
) {
    let mut shutdown = core::pin::pin!(shutdown);
    loop {
        let mut buf = [0u8; MAX_MESSAGE_SIZE];

        let result = {
            let mut recv = core::pin::pin!(socket.recv(&mut buf));
            poll_fn(|cx| {
                if shutdown.as_mut().poll(cx).is_ready() {
                    Poll::Ready(None)
                } else if let Poll::Ready(result) = recv.as_mut().poll(cx) {
                    Poll::Ready(Some(result))
                } else {
                    Poll::Pending
                }
            })
            .await
        };

        match result {
            Some(Ok(ServerRecvResult {
                bytes_read,
                remote_addr,
                local_addr,
                timestamp,
            })) => {
                handle_packet(
                    &mut socket,
                    manager,
                    &buf[0..bytes_read],
                    remote_addr,
                    local_addr,
                    timestamp,
                    &mut stat_handler,
                )
                .await;
            }
            Some(Err(error)) => {
                debug!("Problem receiving packet from interface: {error:?}");
            }
            None => break,
        }
    }
}

async fn handle_packet<S: ServerSocket>(
    socket: &mut S,
    manager: &CsptpManager<impl StateMutex>,
    packet: &[u8],
    remote: S::Addr,
    local: S::Addr,
    timestamp: Timestamp,
    stat_handler: &mut impl ServerStatHandler,
) {
    let Ok(message) = CsptpMessage::deserialize(packet) else {
        debug!("Message could not be parsed, ignoring");
        stat_handler.register(ServerReason::ParseError, ServerResponse::Ignore);
        return;
    };

    if !message.is_request() {
        trace!(
            "Received response in server, ignoring. This is expected if this machine also acts as a client."
        );
        // For pure servers, this is interesting, but mixed client/server will have spurious registrations here.
        stat_handler.register(ServerReason::ParseError, ServerResponse::Ignore);
        return;
    }

    let mut response_buf = [0u8; 128];
    let Ok(response) = manager.state.with_ref(|state| {
        CsptpMessage::new_response(
            &mut response_buf,
            &message,
            timestamp,
            None,
            &state.time_snapshot,
            &state.csptp_state,
        )
    }) else {
        debug!("Could not generate response to csptp request.");
        stat_handler.register(ServerReason::InternalError, ServerResponse::Ignore);
        return;
    };

    let mut send_buf = [0u8; MAX_MESSAGE_SIZE];
    let Ok(size) = response.serialize(&mut send_buf) else {
        debug!("Could not serialize response to csptp request.");
        stat_handler.register(ServerReason::InternalError, ServerResponse::Ignore);
        return;
    };
    let Ok(send_timestamp) = socket.send_event(&send_buf[0..size], local, remote).await else {
        debug!("Could not send event message.");
        stat_handler.register(ServerReason::SendError, ServerResponse::Ignore);
        return;
    };

    let Ok(follow_up) = CsptpMessage::new_follow_up(&response, send_timestamp) else {
        debug!("Could not generate follow up message.");
        stat_handler.register(ServerReason::InternalError, ServerResponse::PartialRepsonse);
        return;
    };

    let mut send_buf = [0u8; MAX_MESSAGE_SIZE];
    let Ok(size) = follow_up.serialize(&mut send_buf) else {
        debug!("Could not serialize follow up message.");
        stat_handler.register(ServerReason::InternalError, ServerResponse::PartialRepsonse);
        return;
    };
    if socket
        .send_general(&send_buf[0..size], local, remote)
        .await
        .is_ok()
    {
        trace!("Handled and responded to csptp request.");
        stat_handler.register(ServerReason::Policy, ServerResponse::ProvideTime);
    } else {
        debug!("Could not send follow up message.");
        stat_handler.register(ServerReason::SendError, ServerResponse::PartialRepsonse);
    }
}

/// Result from receiving a packet from the server socket.
pub struct ServerRecvResult<Addr> {
    /// Number of bytes that were read
    pub bytes_read: usize,
    /// Address of the remote that sent the packet.
    pub remote_addr: Addr,
    /// Address to which the packet was sent.
    pub local_addr: Addr,
    /// Timestamp at which the packet arrived.
    pub timestamp: Timestamp,
}

/// A general network socket for a CSPTP server.
pub trait ServerSocket {
    /// Address type for the socket
    type Addr: Copy;
    /// Type for errors occuring during socket operations.
    type Error: core::fmt::Debug;

    /// Receive a packet from the socket.
    ///
    /// MUST be cancel safe.
    fn recv(
        &mut self,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<ServerRecvResult<Self::Addr>, Self::Error>>;
    /// Send a packet on the event socket, waiting for a timestamp.
    fn send_event(
        &mut self,
        buf: &[u8],
        from: Self::Addr,
        to: Self::Addr,
    ) -> impl Future<Output = Result<Timestamp, Self::Error>>;
    /// Send a packet on the general socket.
    fn send_general(
        &mut self,
        buf: &[u8],
        from: Self::Addr,
        to: Self::Addr,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}
