use super::{BAD_GATEWAY, Failure, HANDSHAKE, MAX_STREAMS};
use crate::{SharedVault, vault::Snapshot};
use h2::{Ping, Reason, RecvStream, SendStream, client};
use http_body_util::StreamBody;
use hudsucker::{Body, futures::stream};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Frame},
};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;

const STREAM_WINDOW: u32 = 64 * 1024;

#[derive(Clone)]
pub(super) struct Client(mpsc::Sender<Open>);

struct Open {
    head: Request<()>,
    empty: bool,
    snapshot: Arc<Snapshot>,
    reply: oneshot::Sender<Result<(client::ResponseFuture, Stream), StatusCode>>,
}

struct Stream {
    send: SendStream<Bytes>,
    finished: mpsc::Sender<()>,
    complete: bool,
}

impl Client {
    pub async fn connect(io: TlsStream<TcpStream>, vault: SharedVault) -> Result<Self, Failure> {
        let flushed = Arc::new(AtomicBool::new(false));
        let (sender, mut connection) = client::Builder::new()
            .enable_push(false)
            .initial_max_send_streams(0) // Wait for the peer's first SETTINGS.
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(MAX_STREAMS * STREAM_WINDOW)
            .max_header_list_size(16 * 1024)
            .handshake(Transport {
                io,
                flushed: flushed.clone(),
            })
            .await?;
        let mut ping = connection.ping_pong().ok_or("missing h2 ping handle")?;
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let keep_alive = async {
                loop {
                    sleep(HANDSHAKE).await;
                    if !matches!(
                        timeout(HANDSHAKE, ping.ping(Ping::opaque())).await,
                        Ok(Ok(_))
                    ) {
                        break;
                    }
                }
            };
            tokio::select! {
                () = drive(connection, sender, rx, vault, &flushed) => (),
                () = keep_alive => (),
            }
        });
        Ok(Self(tx))
    }

    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    pub async fn request(
        &self,
        req: Request<Bytes>,
        snapshot: Arc<Snapshot>,
    ) -> Result<Response<Body>, StatusCode> {
        // The downstream task owns the body, even while waiting for admission.
        let (head, mut body) = req.into_parts();
        let (reply, opened) = oneshot::channel();
        self.0
            .send(Open {
                head: Request::from_parts(head, ()),
                empty: body.is_empty(),
                snapshot,
                reply,
            })
            .await
            .map_err(|_| BAD_GATEWAY)?;
        let (mut response, mut stream) = opened.await.map_err(|_| BAD_GATEWAY)??;
        while !body.is_empty() {
            stream.send.reserve_capacity(body.len());
            let capacity = tokio::select! {
                biased;
                res = &mut response => {
                    stream.send.reserve_capacity(0);
                    return Ok(stream.response(res.map_err(|_| BAD_GATEWAY)?, false));
                }
                credit = poll_fn(|cx| stream.send.poll_capacity(cx)) => {
                    credit.ok_or(BAD_GATEWAY)?.map_err(|_| BAD_GATEWAY)?
                }
            };
            let data = body.split_to(capacity.min(body.len()));
            stream
                .send
                .send_data(data, body.is_empty())
                .map_err(|_| BAD_GATEWAY)?;
        }
        Ok(stream.response(response.await.map_err(|_| BAD_GATEWAY)?, true))
    }
}

// h2's poll_ready can accept one pending stream even at the peer's limit.
// Only the connection driver opens streams, after processing SETTINGS and
// releases. Never yield between the freshness check and driving the new HEADERS.
async fn drive(
    mut connection: client::Connection<Transport, Bytes>,
    mut sender: client::SendRequest<Bytes>,
    mut requests: mpsc::Receiver<Open>,
    vault: SharedVault,
    flushed: &AtomicBool,
) {
    let (finished, mut releases) = mpsc::channel(MAX_STREAMS as usize);
    let mut active = 0;
    let mut pending = None;
    poll_fn(|cx| {
        if Pin::new(&mut connection).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        while let Poll::Ready(Some(())) = releases.poll_recv(cx) {
            active -= 1;
        }
        loop {
            match sender.poll_ready(cx) {
                Poll::Ready(Ok(())) => (),
                // Retire a GOAWAY connection without aborting existing streams.
                Poll::Ready(Err(_)) => requests.close(),
                // A head is still pending inside h2. Resetting it alone would
                // send its HEADERS later, so fail closed instead.
                Poll::Pending => return Poll::Ready(()),
            }
            let mut open = match pending.take() {
                Some(open) => open,
                None => match ready!(requests.poll_recv(cx)) {
                    Some(open) => open,
                    None if active == 0 => return Poll::Ready(()),
                    None => return Poll::Pending,
                },
            };
            if requests.is_closed() || open.reply.poll_closed(cx).is_ready() {
                continue;
            }
            let limit = connection
                .max_concurrent_send_streams()
                .min(MAX_STREAMS as usize);
            if active >= limit || !flushed.load(Relaxed) {
                pending = Some(open);
                return Poll::Pending;
            }
            if !vault.current(&open.snapshot) {
                let _ = open.reply.send(Err(StatusCode::SERVICE_UNAVAILABLE));
                continue;
            }
            let Ok((response, send)) = sender.send_request(open.head, open.empty) else {
                let _ = open.reply.send(Err(BAD_GATEWAY));
                continue;
            };
            // Process the HEADERS before handing off the stream. If SETTINGS
            // reduced the limit in this same poll, the head may still be queued.
            if Pin::new(&mut connection).poll(cx).is_ready()
                || active >= connection.max_concurrent_send_streams()
            {
                return Poll::Ready(());
            }
            active += 1;
            let stream = Stream {
                send,
                finished: finished.clone(),
                complete: false,
            };
            let _ = open.reply.send(Ok((response, stream)));
        }
    })
    .await;
}

// h2 can enqueue HEADERS behind a blocked TLS write even when the peer has
// spare streams. Only admit another head after the driver has flushed its
// previous writes. The driver polls this transport and reads the flag itself.
struct Transport {
    io: TlsStream<TcpStream>,
    flushed: Arc<AtomicBool>,
}

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.flushed.store(false, Relaxed);
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        self.flushed
            .store(matches!(result, Poll::Ready(Ok(()))), Relaxed);
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl Stream {
    fn response(mut self, res: Response<RecvStream>, sent: bool) -> Response<Body> {
        self.complete = sent && res.body().is_end_stream();
        res.map(|recv| {
            if recv.is_end_stream() {
                return Body::empty();
            }
            let frames =
                stream::try_unfold((recv, self), move |(mut recv, mut stream)| async move {
                    let frame = if let Some(data) = recv.data().await {
                        let data = data.map_err(io::Error::other)?;
                        recv.flow_control()
                            .release_capacity(data.len())
                            .map_err(io::Error::other)?;
                        Some(Frame::data(data))
                    } else {
                        recv.trailers()
                            .await
                            .map_err(io::Error::other)?
                            .map(Frame::trailers)
                    };
                    stream.complete = sent && recv.is_end_stream();
                    Ok::<_, hudsucker::Error>(frame.map(|frame| (frame, (recv, stream))))
                });
            Body::from(StreamBody::new(frames))
        })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.complete {
            self.send.send_reset(Reason::CANCEL);
        }
        // One release per admission; the channel holds the entire stream budget.
        let _ = self.finished.try_send(());
    }
}
