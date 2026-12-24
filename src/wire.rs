use http_body_util::{BodyExt, LengthLimitError, Limited};
use hudsucker::{
    Body,
    hyper::{
        StatusCode,
        body::Bytes,
        header::{
            CONNECTION, CONTENT_TYPE, HeaderMap, HeaderName, PROXY_AUTHENTICATE,
            PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
        },
        server::conn::http1,
    },
    hyper_util::rt::TokioTimer,
};
use std::time::Duration;
use tokio::time::timeout;

pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

pub fn alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

pub fn http1() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_TIMEOUT);
    builder
}

pub fn media_type(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let raw = values.next().ok_or(StatusCode::UNSUPPORTED_MEDIA_TYPE)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut parts = raw
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .split(';')
        .map(str::trim);
    let mime = parts.next().unwrap_or_default();
    if let Some(param) = parts.next()
        && (parts.next().is_some()
            || !param.split_once('=').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("charset")
                    && (value.trim().eq_ignore_ascii_case("utf-8")
                        || value.trim().eq_ignore_ascii_case("\"utf-8\""))
            }))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    Ok(mime)
}

pub async fn read_body(body: Body, limit: usize) -> Result<Bytes, StatusCode> {
    let collected = timeout(HTTP_TIMEOUT, Limited::new(body, limit).collect())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
    if collected.trailers().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(collected.to_bytes())
}

// Connection options describe just one HTTP leg, not the next one.
pub fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), ()> {
    let mut nominated = Vec::new();
    for value in headers.get_all(CONNECTION) {
        for name in value.to_str().map_err(|_| ())?.split(',') {
            nominated.push(name.trim().parse::<HeaderName>().map_err(|_| ())?);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    Ok(())
}
