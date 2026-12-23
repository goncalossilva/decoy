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
    futures::stream,
    hyper::{
        Method, Request, Response, StatusCode,
        body::{Body as _, Incoming},
        client::conn::http1,
        header::{HOST, UPGRADE},
        service::service_fn,
        upgrade,
    },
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
use hyper_rustls::{ConfigBuilderExt, HttpsConnectorBuilder};
use std::{
    convert::Infallible, env, error::Error, fs::File, io, os::unix::fs::MetadataExt, sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

const HANDSHAKE: Duration = Duration::from_secs(15);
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
    let handler = Handler {
        tls: TlsConnector::from(Arc::new(config.clone())),
        ca: ca.clone(),
        vault,
        slots: Arc::new(Semaphore::new(128)),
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
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, _: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let deny = || empty(StatusCode::FORBIDDEN).into();
        let Some(origin) = req.uri().authority().and_then(Origin::from_authority) else {
            return deny();
        };
        if req.method() != Method::CONNECT
            || req.uri().scheme().is_some()
            || (req.headers().contains_key(HOST) && !host_matches(&req, &origin))
        {
            return deny();
        }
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

    async fn intercept(&self, upgrade: upgrade::OnUpgrade, origin: Origin) -> Result<(), Failure> {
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
        let upstream = Mutex::new(None);
        let service = service_fn(|req: Request<_>| async {
            let result = self.forward(req.map(Body::from), &origin, &upstream).await;
            Ok::<_, Infallible>(result.unwrap_or_else(empty))
        });
        wire::http1()
            .serve_connection(TokioIo::new(stream), service)
            .await?;
        Ok(())
    }

    async fn forward(
        &self,
        mut req: Request<Body>,
        origin: &Origin,
        upstream: &Mutex<Option<http1::SendRequest<Body>>>,
    ) -> Result<Response<Body>, StatusCode> {
        if !host_matches(&req, origin)
            || req.uri().authority().is_some()
            || !req.uri().path().starts_with('/')
            || matches!(*req.method(), Method::CONNECT | Method::TRACE)
            || req.headers().contains_key(UPGRADE)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let snapshot = rewrite::request(&mut req, &self.vault, origin).await?;
        req.headers_mut().insert(
            HOST,
            origin
                .to_string()
                .parse()
                .map_err(|_| StatusCode::BAD_REQUEST)?,
        );

        // One verified upstream per client TLS session, never shared across
        // origins. Check the exact snapshot after DNS/TCP/TLS and never replay.
        let mut slot = upstream.lock().await;
        let mut sender = timeout(HANDSHAKE, async {
            if let Some(mut sender) = slot.take()
                && sender.ready().await.is_ok()
            {
                return Ok(sender);
            }
            self.connect(origin).await
        })
        .await
        .map_err(|_| TIMED_OUT)?
        .map_err(|_| BAD_GATEWAY)?;
        if !self.vault.current(&snapshot) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        drop(snapshot);
        let mut res = timeout(HTTP_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| TIMED_OUT)?
            .map_err(|_| BAD_GATEWAY)?;
        wire::strip_hop_headers(res.headers_mut()).map_err(|()| BAD_GATEWAY)?;
        *slot = Some(sender);
        Ok(res.map(response_body))
    }

    async fn connect(&self, origin: &Origin) -> Result<http1::SendRequest<Body>, Failure> {
        let name = ServerName::try_from(origin.host.trim_matches(['[', ']']).to_owned())?;
        let tcp = TcpStream::connect(origin.to_string()).await?;
        let stream = self.tls.connect(name, tcp).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        sender.ready().await?;
        Ok(sender)
    }
}

async fn tunnel(upgrade: upgrade::OnUpgrade, origin: Origin) -> Result<(), Failure> {
    let mut client = TokioIo::new(upgrade.await?);
    let mut server = timeout(HANDSHAKE, TcpStream::connect(origin.to_string())).await??;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

fn response_body(body: Incoming) -> Body {
    if body.is_end_stream() {
        return Body::empty();
    }
    let frames = stream::try_unfold(body, |mut body| async move {
        let frame = timeout(HTTP_TIMEOUT, body.frame())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .transpose()?;
        Ok::<_, hudsucker::Error>(frame.map(|frame| (frame, body)))
    });
    Body::from(StreamBody::new(frames))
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
