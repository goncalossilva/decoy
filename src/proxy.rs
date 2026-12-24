use crate::{
    SharedVault,
    ca::Ca,
    origin::Origin,
    rewrite,
    wire::{self, HTTP_TIMEOUT},
};
use http_body_util::{BodyExt, StreamBody};
use hudsucker::{
    Body, HttpContext, HttpHandler, Proxy, RequestOrResponse,
    certificate_authority::CertificateAuthority,
    futures::{future::Either, stream},
    hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        server::conn::auto,
    },
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
        server::Acceptor,
    },
};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Body as _, Incoming},
    client::conn::{http1, http2},
    header::{COOKIE, EXPECT, HOST, HeaderMap, HeaderValue, UPGRADE},
    http::uri::PathAndQuery,
    rt::Executor,
    server::conn::http2::Builder as H2Server,
    service::service_fn,
    upgrade,
};
use hyper_rustls::{ConfigBuilderExt, HttpsConnectorBuilder};
use std::{
    convert::Infallible, env, error::Error, fs::File, io, os::unix::fs::MetadataExt, sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{MappedMutexGuard, Mutex, MutexGuard, Notify, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

const HANDSHAKE: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 128;
const MAX_STREAMS: u32 = 16;
const STREAM_WINDOW: u32 = 64 * 1024;
const CACHED_SENDERS: usize = 2;
const BAD_GATEWAY: StatusCode = StatusCode::BAD_GATEWAY;
const TIMED_OUT: StatusCode = StatusCode::GATEWAY_TIMEOUT;
type Failure = Box<dyn Error + Send + Sync>;

pub async fn serve(
    listener: TcpListener,
    vault: SharedVault,
    ca: Ca,
) -> Result<(), Box<dyn Error>> {
    let config = tls_config()?;
    let mut server = auto::Builder::new(TokioExecutor::new()).http1_only();
    server
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_TIMEOUT);
    let mut intercepted = config.clone();
    intercepted.alpn_protocols = wire::alpn();
    let handler = Handler {
        tls: TlsConnector::from(Arc::new(intercepted)),
        ca: ca.clone(),
        vault,
        slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        requests: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
    };
    Proxy::builder()
        .with_listener(listener)
        .with_ca(ca)
        .with_http_connector(
            HttpsConnectorBuilder::new()
                .with_tls_config(config)
                .https_only()
                .enable_http1()
                .build(),
        )
        .with_server(server)
        .with_http_handler(handler)
        .build()?
        .start()
        .await?;
    Ok(())
}

#[derive(Clone)]
struct Handler {
    tls: TlsConnector,
    ca: Ca,
    vault: SharedVault,
    slots: Arc<Semaphore>,
    requests: Arc<Semaphore>,
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, _: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let deny = || empty(StatusCode::FORBIDDEN).into();
        if req.method() != Method::CONNECT
            || req.version() == Version::HTTP_2
            || req.uri().scheme().is_some()
        {
            return deny();
        }
        let Some(origin) = authority(&req) else {
            return deny();
        };
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            return empty(StatusCode::SERVICE_UNAVAILABLE).into();
        };
        let Ok(listed) = self.listed(&origin).await else {
            return empty(StatusCode::SERVICE_UNAVAILABLE).into();
        };

        // Hudsucker 0.25 reads a prefix even for tunnels, can fall back to a
        // tunnel on short TLS reads, and normalizes absolute inner targets.
        // Take ownership here so the CONNECT decision cannot change later.
        let upgrade = upgrade::on(req);
        let handler = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if listed {
                let _ = handler.intercept(upgrade, origin).await;
            } else {
                let _ = tunnel(upgrade, origin).await;
            }
        });
        Response::new(Body::empty()).into()
    }
}

impl Handler {
    async fn listed(&self, origin: &Origin) -> Result<bool, &'static str> {
        Ok(self.vault.snapshot().await?.entries.contains_key(origin))
    }

    async fn intercept(self, upgrade: upgrade::OnUpgrade, origin: Origin) -> Result<(), Failure> {
        let client = TokioIo::new(upgrade.await?);
        let hello = timeout(
            HANDSHAKE,
            LazyConfigAcceptor::new(Acceptor::default(), client),
        )
        .await??;
        if hello
            .client_hello()
            .server_name()
            .is_some_and(|s| !s.eq_ignore_ascii_case(&origin.host))
        {
            return Err("SNI mismatch".into());
        }
        // A delayed ClientHello may span a revocation. Never cancel a shared
        // refresh just because the client's TLS handshake deadline elapsed.
        if !self.listed(&origin).await? {
            return Err("origin no longer listed".into());
        }
        let config = self
            .ca
            .gen_server_config(&origin.to_string().parse()?)
            .await;
        let stream = timeout(HANDSHAKE, hello.into_stream(config)).await??;
        let session = Arc::new(Session {
            origin,
            vault: self.vault,
            tls: self.tls,
            requests: self.requests,
            upstream: Mutex::default(),
        });
        let headers = Notify::new();
        let service = service_fn(|req: Request<Incoming>| {
            headers.notify_one();
            let session = session.clone();
            async move {
                let result = session.forward(req.map(Body::from)).await;
                Ok::<_, Infallible>(result.unwrap_or_else(empty))
            }
        });
        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Ok(wire::http1()
                .serve_connection(TokioIo::new(stream), service)
                .await?);
        }

        let mut connection = H2Server::new(StreamExecutor)
            .max_concurrent_streams(MAX_STREAMS)
            .serve_connection(TokioIo::new(stream), service);
        // Only complete headers renew the deadline. Don't drain an unfinished preface.
        let mut started = false;
        loop {
            tokio::select! {
                result = &mut connection => return Ok(result?),
                () = headers.notified() => started = true,
                () = sleep(HTTP_TIMEOUT) => break,
            }
        }
        if started {
            std::pin::Pin::new(&mut connection).graceful_shutdown();
            timeout(HTTP_TIMEOUT, connection).await??;
        }
        Ok(())
    }
}

// A sender is scoped to exactly one intercepted CONNECT, never pooled by TLS name.
struct Session {
    origin: Origin,
    vault: SharedVault,
    tls: TlsConnector,
    requests: Arc<Semaphore>,
    upstream: Mutex<Vec<Upstream>>,
}

enum Upstream {
    Http1(http1::SendRequest<Body>),
    Http2(http2::SendRequest<Body>),
}

impl Session {
    async fn forward(&self, mut req: Request<Body>) -> Result<Response<Body>, StatusCode> {
        let downstream = req.version();
        let path = checked_target(&req, &self.origin)?;
        // Bound in-flight requests across sessions, not just per connection.
        let permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let snapshot = rewrite::request(&mut req, &self.vault, &self.origin).await?;

        let mut sender = timeout(HANDSHAKE, self.checkout())
            .await
            .map_err(|_| TIMED_OUT)?
            .map_err(|_| BAD_GATEWAY)?;
        // Recheck after negotiation. Hyper may still queue h2 requests after dispatch.
        if !self.vault.current(&snapshot) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        drop(snapshot);
        let authority = self.origin.to_string();
        let response = match &mut *sender {
            Upstream::Http1(tx) => {
                if downstream == Version::HTTP_2 {
                    join_cookies(req.headers_mut())?;
                }
                *req.version_mut() = Version::HTTP_11;
                *req.uri_mut() = path.into();
                req.headers_mut().insert(
                    HOST,
                    authority.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
                );
                Either::Left(tx.send_request(req))
            }
            Upstream::Http2(tx) => {
                *req.version_mut() = Version::HTTP_2;
                *req.uri_mut() = Uri::builder()
                    .scheme("https")
                    .authority(authority)
                    .path_and_query(path)
                    .build()
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                req.headers_mut().remove(HOST);
                Either::Right(tx.send_request(req))
            }
        };
        drop(sender);
        let mut res = timeout(HTTP_TIMEOUT, response)
            .await
            .map_err(|_| TIMED_OUT)?
            .map_err(|_| BAD_GATEWAY)?;
        wire::strip_hop_headers(res.headers_mut()).map_err(|()| BAD_GATEWAY)?;
        *res.version_mut() = downstream;
        Ok(res.map(|body| response_body(body, permit)))
    }

    async fn checkout(&self) -> Result<MappedMutexGuard<'_, Upstream>, Failure> {
        let mut pool = self.upstream.lock().await;
        pool.retain(|sender| !sender.is_closed());
        if let Some(index) = pool.iter().position(Upstream::is_ready) {
            return Ok(MutexGuard::map(pool, |senders| &mut senders[index]));
        }
        let sender = if pool.is_empty() {
            // Serialize the first negotiation so siblings can share h2.
            self.connect().await?
        } else {
            // Only HTTP/1 can be busy. Don't block reuse during an extra dial.
            drop(pool);
            let sender = self.connect().await?;
            pool = self.upstream.lock().await;
            sender
        };
        pool.insert(0, sender);
        pool.truncate(CACHED_SENDERS);
        Ok(MutexGuard::map(pool, |senders| &mut senders[0]))
    }

    async fn connect(&self) -> Result<Upstream, Failure> {
        let name = ServerName::try_from(self.origin.host.trim_matches(['[', ']']).to_owned())?;
        let tcp = TcpStream::connect(self.origin.to_string()).await?;
        let stream = self.tls.connect(name, tcp).await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(stream);
        if h2 {
            let (sender, connection) = http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .keep_alive_interval(HANDSHAKE)
                .keep_alive_timeout(HANDSHAKE)
                .keep_alive_while_idle(true)
                .initial_stream_window_size(STREAM_WINDOW)
                .initial_connection_window_size(MAX_STREAMS * STREAM_WINDOW)
                .handshake(io)
                .await?;
            tokio::spawn(connection);
            Ok(Upstream::Http2(sender))
        } else {
            let (mut sender, connection) = http1::handshake(io).await?;
            tokio::spawn(connection);
            sender.ready().await?;
            Ok(Upstream::Http1(sender))
        }
    }
}

impl Upstream {
    fn is_closed(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_ready(),
            Self::Http2(sender) => sender.is_ready(),
        }
    }
}

async fn tunnel(upgrade: upgrade::OnUpgrade, origin: Origin) -> Result<(), Failure> {
    let mut client = TokioIo::new(upgrade.await?);
    let mut server = timeout(HANDSHAKE, TcpStream::connect(origin.to_string())).await??;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

// Hyper stops polling the body while waiting for h2 send credit. Run the
// inactivity timer in the stream task so a stall resets only that stream.
tokio::task_local! { static RESPONSE_PROGRESS: Arc<Notify>; }

#[derive(Clone)]
struct StreamExecutor;

impl<F: Future<Output = ()> + Send + 'static> Executor<F> for StreamExecutor {
    fn execute(&self, stream: F) {
        tokio::spawn(async move {
            let progress = Arc::new(Notify::new());
            let stalled = async {
                progress.notified().await;
                while timeout(HTTP_TIMEOUT, progress.notified()).await.is_ok() {}
            };
            tokio::select! {
                () = RESPONSE_PROGRESS.scope(progress.clone(), stream) => (),
                () = stalled => (),
            }
        });
    }
}

fn response_body(body: Incoming, permit: OwnedSemaphorePermit) -> Body {
    if body.is_end_stream() {
        return Body::empty();
    }
    let frames = stream::try_unfold((body, permit), |(mut body, permit)| async move {
        let frame = timeout(HTTP_TIMEOUT, body.frame())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .transpose()?;
        let _ = RESPONSE_PROGRESS.try_with(|progress| progress.notify_one());
        Ok::<_, hudsucker::Error>(frame.map(|frame| (frame, (body, permit))))
    });
    Body::from(StreamBody::new(frames))
}

fn join_cookies(headers: &mut HeaderMap) -> Result<(), StatusCode> {
    let cookies = headers.get_all(COOKIE);
    if cookies.iter().nth(1).is_some() {
        let parts: Vec<_> = cookies.iter().map(HeaderValue::as_bytes).collect();
        let mut value = HeaderValue::from_bytes(&parts.join(&b"; "[..]))
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        value.set_sensitive(true);
        headers.insert(COOKIE, value);
    }
    Ok(())
}

fn checked_target(req: &Request<Body>, origin: &Origin) -> Result<PathAndQuery, StatusCode> {
    let uri = req.uri();
    let bound = match req.version() {
        Version::HTTP_2 => {
            uri.scheme_str() == Some("https") && authority(req).as_ref() == Some(origin)
        }
        Version::HTTP_10 | Version::HTTP_11 => {
            uri.authority().is_none() && host_matches(req, origin)
        }
        _ => false,
    };
    if !bound
        || matches!(*req.method(), Method::CONNECT | Method::TRACE)
        || req.headers().contains_key(UPGRADE)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if req.version() == Version::HTTP_2 && req.headers().contains_key(EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    uri.path_and_query()
        .filter(|path| path.as_str().starts_with('/'))
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)
}

// CONNECT and h2 require an authority. An optional Host must agree with it.
fn authority(req: &Request<Body>) -> Option<Origin> {
    let origin = Origin::from_authority(req.uri().authority()?)?;
    (!req.headers().contains_key(HOST) || host_matches(req, &origin)).then_some(origin)
}

fn host_matches(req: &Request<Body>, origin: &Origin) -> bool {
    let mut hosts = req.headers().get_all(HOST).iter();
    hosts
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(Origin::parse)
        .as_ref()
        == Some(origin)
        && hosts.next().is_none()
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut res = Response::new(Body::empty());
    *res.status_mut() = status;
    res
}

fn tls_config() -> Result<ClientConfig, Box<dyn Error>> {
    let builder = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()?;
    let tls = if let Some(path) = env::var_os("DECOY_UPSTREAM_CA") {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o022 != 0 {
            return Err("unsafe upstream CA bundle".into());
        }
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_reader_iter(file) {
            roots.add(cert?)?;
        }
        if roots.is_empty() {
            return Err("empty upstream CA bundle".into());
        }
        builder.with_root_certificates(roots)
    } else {
        builder.with_webpki_roots()
    };
    Ok(tls.with_no_client_auth())
}
