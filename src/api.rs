use crate::{SharedVault, origin::Origin, wire};
use hudsucker::{
    Body,
    hyper::{
        Method, Request, Response, StatusCode,
        body::Incoming,
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue},
        service::service_fn,
    },
    hyper_util::rt::TokioIo,
};
use serde::Deserialize;
use serde_json::json;
use std::{convert::Infallible, io, ops::Bound, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::sleep};

pub async fn serve(listener: TcpListener, vault: SharedVault, token: String) -> io::Result<()> {
    let auth: Arc<str> = format!("Bearer {token}").into();
    let slots = Arc::new(Semaphore::new(32));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let socket = match listener.accept().await {
            Ok((socket, _)) => socket,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::Unsupported
                ) =>
            {
                return Err(e);
            }
            Err(e) => {
                eprintln!("control accept failed: {:?}", e.kind());
                sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let (auth, vault) = (auth.clone(), vault.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let service = service_fn(|req| async {
                let mut res = credentials(req, &auth, &vault)
                    .await
                    .unwrap_or_else(|status| {
                        let mut res = Response::new(Body::empty());
                        *res.status_mut() = status;
                        res
                    });
                res.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                Ok::<_, Infallible>(res)
            });
            let _ = wire::http1()
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLogin {
    name: String,
    uri: String,
    username: String,
}

async fn credentials(
    req: Request<Incoming>,
    auth: &str,
    vault: &SharedVault,
) -> Result<Response<Body>, StatusCode> {
    let mut supplied = req.headers().get_all(AUTHORIZATION).iter();
    let value = supplied.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if supplied.next().is_some() || !bool::from(value.as_bytes().ct_eq(auth.as_bytes())) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if req.uri().path() != "/credentials" {
        return Err(StatusCode::NOT_FOUND);
    }
    match *req.method() {
        Method::GET => {
            let filter = req.uri().query().map(host_filter).transpose()?;
            let snapshot = vault
                .snapshot()
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let bound = filter.as_ref().map_or(Bound::Unbounded, Bound::Included);
            let mut list = Vec::new();
            for (origin, accounts) in snapshot.entries.range::<Origin, _>((bound, bound)) {
                for (slug, group) in accounts {
                    for login in group {
                        list.push(json!({
                            "host": origin.to_string(), "slug": slug,
                            "has_username": login.username.is_some(),
                            "has_password": login.password.is_some(), "has_totp": login.has_totp,
                        }));
                    }
                }
            }
            let mut res = Response::new(Body::from(
                serde_json::to_vec(&list).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            ));
            res.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(res)
        }
        Method::POST => {
            if req.uri().query().is_some()
                || req.headers().contains_key(CONTENT_ENCODING)
                || !wire::media_type(req.headers())?.eq_ignore_ascii_case("application/json")
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let bytes = wire::read_body(req.into_body().into(), 8192).await?;
            let item: NewLogin =
                serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
            vault.create(&item.name, &item.uri, &item.username).await?;
            let mut res = Response::new(Body::empty());
            *res.status_mut() = StatusCode::CREATED;
            Ok(res)
        }
        _ => Err(StatusCode::METHOD_NOT_ALLOWED),
    }
}

fn host_filter(query: &str) -> Result<Origin, StatusCode> {
    let mut params = form_urlencoded::parse(query.as_bytes());
    let (key, host) = params.next().ok_or(StatusCode::BAD_REQUEST)?;
    if key != "host" || params.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Origin::parse(&host).ok_or(StatusCode::BAD_REQUEST)
}
