// Vendored from libp2p-stream 0.5.0-alpha (https://github.com/libp2p/rust-libp2p),
// MIT, Copyright Parity Technologies (UK) Ltd. and the rust-libp2p contributors;
// see LICENSE in this directory. Algod DAO modifications (issue #2762) are MIT too.
//
// SPDX-License-Identifier: MIT

use core::fmt;
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures::{
    SinkExt as _, StreamExt as _,
    channel::{mpsc, oneshot},
};
use libp2p_identity::PeerId;
use libp2p_swarm::{ConnectionId, Stream, StreamProtocol};

use crate::{AlreadyRegistered, Connection, handler::NewStream, shared::Shared};

/// A (remote) control for opening new streams and registration of inbound protocols.
///
/// A [`Control`] can be cloned and thus allows for concurrent access.
#[derive(Clone)]
pub struct Control {
    shared: Arc<Mutex<Shared>>,
}

impl Control {
    pub(crate) fn new(shared: Arc<Mutex<Shared>>) -> Self {
        Self { shared }
    }

    /// Attempt to open a new stream for the given protocol and peer.
    ///
    /// In case we are currently not connected to the peer,
    /// we will attempt to make a new connection.
    ///
    /// ## Backpressure
    ///
    /// [`Control`]s support backpressure similarly to bounded channels:
    /// Each [`Control`] has a guaranteed slot for internal messages.
    /// A single control will always open one stream at a
    /// time which is enforced by requiring `&mut self`.
    ///
    /// This backpressure mechanism breaks if you clone [`Control`]s excessively.
    pub async fn open_stream(
        &mut self,
        peer: PeerId,
        protocol: StreamProtocol,
    ) -> Result<Stream, OpenStreamError> {
        tracing::debug!(%peer, "Requesting new stream");

        let sender = Shared::lock(&self.shared).sender(peer);
        let (stream, _) = Self::request(sender, vec![protocol]).await?;

        Ok(stream)
    }

    /// Open a new stream on `connection`, for the first of `protocols` that the
    /// peer supports. Unlike [`Self::open_stream`] this never dials.
    ///
    /// algod-rust (issue #2816), after go-algorand's `newStreamOnConn`.
    pub async fn open_stream_on(
        &mut self,
        connection: ConnectionId,
        protocols: Vec<StreamProtocol>,
    ) -> Result<(Stream, StreamProtocol), OpenStreamError> {
        let sender = Shared::lock(&self.shared).sender_of(connection);
        let sender = sender
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "connection closed"))?;

        Self::request(sender, protocols).await
    }

    /// The open connections, of all peers.
    ///
    /// algod-rust (issue #2816): a closed connection is gone from here before
    /// the swarm reports [`SwarmEvent::ConnectionClosed`].
    ///
    /// [`SwarmEvent::ConnectionClosed`]: libp2p_swarm::SwarmEvent::ConnectionClosed
    pub fn connections(&self) -> Vec<Connection> {
        Shared::lock(&self.shared).connections()
    }

    async fn request(
        mut connection: mpsc::Sender<NewStream>,
        protocols: Vec<StreamProtocol>,
    ) -> Result<(Stream, StreamProtocol), OpenStreamError> {
        let (sender, receiver) = oneshot::channel();

        connection
            .send(NewStream { protocols, sender })
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))?;

        receiver
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))?
    }

    /// Accept inbound streams for the provided protocol.
    ///
    /// To stop accepting streams, simply drop the returned [`IncomingStreams`] handle.
    pub fn accept(
        &mut self,
        protocol: StreamProtocol,
    ) -> Result<IncomingStreams, AlreadyRegistered> {
        Shared::lock(&self.shared).accept(protocol)
    }
}

/// Errors while opening a new stream.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenStreamError {
    /// The remote supports none of the requested protocols.
    UnsupportedProtocol(Vec<StreamProtocol>),
    /// IO Error that occurred during the protocol handshake.
    Io(std::io::Error),
}

impl From<std::io::Error> for OpenStreamError {
    fn from(v: std::io::Error) -> Self {
        Self::Io(v)
    }
}

impl fmt::Display for OpenStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenStreamError::UnsupportedProtocol(p) => {
                let p: Vec<&str> = p.iter().map(AsRef::as_ref).collect();
                let p = p.join(", ");
                write!(f, "failed to open stream: remote peer does not support {p}")
            }
            OpenStreamError::Io(e) => {
                write!(f, "failed to open stream: io error: {e}")
            }
        }
    }
}

impl std::error::Error for OpenStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// A handle to inbound streams for a particular protocol.
#[must_use = "Streams do nothing unless polled."]
pub struct IncomingStreams {
    receiver: mpsc::UnboundedReceiver<(Connection, Stream)>,
}

impl IncomingStreams {
    pub(crate) fn new(receiver: mpsc::UnboundedReceiver<(Connection, Stream)>) -> Self {
        Self { receiver }
    }
}

impl futures::Stream for IncomingStreams {
    type Item = (Connection, Stream);

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_next_unpin(cx)
    }
}
