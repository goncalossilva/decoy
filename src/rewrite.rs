use crate::{
    origin::Origin,
    vault::{Accounts, Snapshot, Vault},
    wire,
};
use base64::prelude::*;
use hudsucker::hyper::body::Body as _;
use hudsucker::{
    Body,
    hyper::{
        Request, StatusCode,
        header::{
            AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, HOST, HeaderMap,
            ORIGIN, PROXY_AUTHORIZATION, REFERER, TRAILER,
        },
    },
};
use percent_encoding::percent_decode;
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    sync::Arc,
};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENY: StatusCode = StatusCode::FORBIDDEN;
const STALE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const UNSUPPORTED: StatusCode = StatusCode::UNSUPPORTED_MEDIA_TYPE;
const LIMIT: usize = 1024 * 1024;

pub async fn request(
    req: &mut Request<Body>,
    vault: &Vault,
    origin: &Origin,
) -> Result<Arc<Snapshot>, StatusCode> {
    let headers = req.headers();
    if headers.contains_key(CONTENT_ENCODING)
        || headers.contains_key(TRAILER)
        || headers.contains_key(PROXY_AUTHORIZATION)
        || headers.get_all(AUTHORIZATION).iter().count() > 1
        || headers.get_all(CONTENT_TYPE).iter().count() > 1
    {
        return Err(BAD);
    }
    if let Some(path) = req.uri().path_and_query() {
        let decoded: Vec<_> = percent_decode(path.as_str().as_bytes()).collect();
        if decoded
            .windows(b"DECOY_".len())
            .any(|part| part == b"DECOY_")
        {
            return Err(BAD);
        }
    }
    wire::strip_hop_headers(req.headers_mut()).map_err(|()| BAD)?;
    let body = std::mem::replace(req.body_mut(), Body::empty());
    let payload = if body.is_end_stream() {
        None
    } else {
        let mime = wire::media_type(req.headers())?.to_ascii_lowercase();
        let json = mime == "application/json" || mime.ends_with("+json");
        if !json && mime != "application/x-www-form-urlencoded" {
            return Err(UNSUPPORTED);
        }
        Some((json, wire::read_body(body, LIMIT).await?))
    };
    let snapshot = vault.snapshot().await.map_err(|_| STALE)?;
    let mut fields = Fields {
        accounts: snapshot.entries.get(origin).ok_or(DENY)?,
        snapshot: &snapshot,
        vault,
        codes: HashMap::new(),
        budget: LIMIT,
    };
    fields.headers(req.headers_mut()).await?;
    if let Some((json, bytes)) = payload
        && !bytes.is_empty()
    {
        let output = if json {
            fields.json(&bytes).await?
        } else {
            fields.form(&bytes).await?
        };
        if output.len() > LIMIT {
            return Err(LARGE);
        }
        req.headers_mut()
            .insert(CONTENT_LENGTH, output.len().into());
        *req.body_mut() = Body::from(output);
    }
    if !vault.current(&snapshot) {
        return Err(STALE);
    }
    Ok(snapshot)
}

struct Fields<'a> {
    accounts: &'a Accounts,
    snapshot: &'a Arc<Snapshot>,
    vault: &'a Vault,
    codes: HashMap<&'a str, String>,
    budget: usize,
}

impl Fields<'_> {
    async fn headers(&mut self, headers: &mut HeaderMap) -> Result<(), StatusCode> {
        for (name, value) in headers.iter_mut() {
            let raw = value.to_str().map_err(|_| BAD)?;
            if matches!(
                *name,
                HOST | CONTENT_TYPE | CONTENT_LENGTH | EXPECT | ORIGIN | REFERER
            ) {
                reject_token(raw)?;
                continue;
            }
            let replacement = if *name == AUTHORIZATION {
                self.auth(raw).await?
            } else {
                self.resolve(raw).await?
            };
            if let Some(text) = replacement {
                if text.trim() != text || !text.bytes().all(|c| c.is_ascii_graphic() || c == b' ') {
                    return Err(BAD);
                }
                *value = text.parse().map_err(|_| BAD)?;
                value.set_sensitive(true);
            }
        }
        Ok(())
    }

    async fn auth(&mut self, raw: &str) -> Result<Option<String>, StatusCode> {
        let (scheme, token) = raw.split_once(' ').unwrap_or((raw, ""));
        let token = token.trim_start_matches(' ');
        if scheme.eq_ignore_ascii_case("basic") {
            let pair = BASE64_STANDARD.decode(token).map_err(|_| BAD)?;
            let pair = std::str::from_utf8(&pair).map_err(|_| BAD)?;
            let (user, pass) = pair.split_once(':').ok_or(BAD)?;
            let user = self.resolve(user).await?.unwrap_or_else(|| user.to_owned());
            let pass = self.resolve(pass).await?.unwrap_or_else(|| pass.to_owned());
            if user.contains(':') || user.chars().chain(pass.chars()).any(char::is_control) {
                return Err(BAD);
            }
            let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
            Ok(Some(format!("Basic {encoded}")))
        } else if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
            if token.is_empty() {
                return Err(BAD);
            }
            let resolved = self.resolve(token).await?;
            if resolved
                .as_ref()
                .is_some_and(|s| s.contains(char::is_whitespace))
            {
                return Err(BAD);
            }
            Ok(resolved.map(|s| format!("{scheme} {s}")))
        } else {
            self.resolve(raw).await
        }
    }

    async fn json(&mut self, bytes: &[u8]) -> Result<Vec<u8>, StatusCode> {
        // Validate the document, then splice only string values. A Value round trip
        // would silently drop duplicate keys and round large numbers.
        let mut rest = std::str::from_utf8(bytes).map_err(|_| BAD)?;
        serde_json::from_str::<serde::de::IgnoredAny>(rest).map_err(|_| BAD)?;
        let mut out = Vec::with_capacity(bytes.len());
        let mut objects = Vec::new();
        let mut otp_key = false;
        while let Some(i) = rest.find(['{', '}', '"']) {
            let (prefix, token) = rest.split_at(i);
            // Only a direct string value follows its key with just a colon and whitespace.
            let otp_value = std::mem::take(&mut otp_key) && prefix.trim() == ":";
            out.extend_from_slice(prefix.as_bytes());
            rest = token;
            let first = rest.as_bytes()[0];
            if first != b'"' {
                if first == b'{' {
                    objects.push(HashSet::new());
                } else {
                    objects.pop().ok_or(BAD)?;
                }
                out.push(first);
                rest = &rest[1..];
                continue;
            }
            let mut strings = serde_json::Deserializer::from_str(rest).into_iter::<String>();
            let text = strings.next().ok_or(BAD)?.map_err(|_| BAD)?;
            let (literal, tail) = rest.split_at(strings.byte_offset());
            rest = tail;
            if rest.trim_start().starts_with(':') {
                reject_token(&text)?;
                otp_key = is_otp_field(&text);
                if !objects.last_mut().ok_or(BAD)?.insert(text) {
                    return Err(BAD);
                }
            } else if let Some(value) = self.resolve(otp_alias(&text, otp_value)).await? {
                serde_json::to_writer(&mut out, &value).map_err(|_| BAD)?;
                continue;
            }
            out.extend_from_slice(literal.as_bytes());
        }
        out.extend_from_slice(rest.as_bytes());
        Ok(out)
    }

    async fn form(&mut self, bytes: &[u8]) -> Result<Vec<u8>, StatusCode> {
        // form_urlencoded tolerates broken escapes and replaces invalid UTF-8.
        for (i, &byte) in bytes.iter().enumerate() {
            if byte == b'%'
                && !bytes
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
            {
                return Err(BAD);
            }
        }
        percent_decode(bytes).decode_utf8().map_err(|_| BAD)?;
        let mut out = String::new();
        for (key, value) in form_urlencoded::parse(bytes) {
            reject_token(&key)?;
            let replacement = self.resolve(otp_alias(&value, is_otp_field(&key))).await?;
            form_urlencoded::Serializer::new(&mut out)
                .append_pair(&key, replacement.as_deref().unwrap_or(&value));
        }
        Ok(out.into_bytes())
    }

    async fn resolve(&mut self, raw: &str) -> Result<Option<String>, StatusCode> {
        let Some((field, slug)) = reference(raw)? else {
            return Ok(None);
        };
        let group = if slug.is_empty() {
            if self.accounts.len() != 1 {
                return Err(StatusCode::CONFLICT);
            }
            self.accounts.values().next()
        } else {
            self.accounts.get(&slug)
        }
        .ok_or(DENY)?;
        let [login] = group.as_slice() else {
            return Err(StatusCode::CONFLICT);
        };
        let value = match field {
            Field::Username => login.username.as_ref().ok_or(DENY)?,
            Field::Password => login.password.as_ref().ok_or(DENY)?,
            Field::Totp => {
                if !login.has_totp {
                    return Err(DENY);
                }
                match self.codes.entry(&login.id) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        entry.insert(self.vault.totp(self.snapshot, &login.id).await?)
                    }
                }
            }
        };
        self.budget = self.budget.checked_sub(value.len()).ok_or(LARGE)?;
        Ok(Some(value.clone()))
    }
}

fn is_otp_field(key: &str) -> bool {
    [
        "otp",
        "totp",
        "otpCode",
        "otp_code",
        "otp-code",
        "totpCode",
        "totp_code",
        "totp-code",
        "oneTimeCode",
        "one_time_code",
        "one-time-code",
    ]
    .iter()
    .any(|name| key.eq_ignore_ascii_case(name))
}

fn otp_alias(value: &str, otp_field: bool) -> &str {
    if otp_field && value == "000000" {
        "DECOY_TOTP"
    } else {
        value
    }
}

enum Field {
    Username,
    Password,
    Totp,
}

fn reference(raw: &str) -> Result<Option<(Field, String)>, StatusCode> {
    use Field::{Password, Totp, Username};
    let (field, slug) = if let Some(token) = raw.strip_prefix("DECOY_") {
        let (field, slug) = token.split_once('_').unwrap_or((token, ""));
        let field = match field {
            "USERNAME" | "EMAIL" => Username,
            "PASSWORD" | "SECRET" => Password,
            "TOTP" => Totp,
            _ => return Err(BAD),
        };
        if token.ends_with('_')
            || !slug
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(BAD);
        }
        return Ok(Some((field, slug.to_ascii_lowercase().replace('_', "-"))));
    } else if matches!(raw, "decoy" | "user@decoy.invalid") {
        (Username, "")
    } else if let Some(name) = raw
        .strip_suffix("@decoy.invalid")
        .map(|s| s.strip_prefix("user+").unwrap_or(s))
        .or_else(|| raw.strip_prefix("decoy-"))
    {
        if name.is_empty() {
            return Err(BAD);
        }
        (Username, name)
    } else if let Some(name) = raw.strip_prefix("Decoy123456!") {
        (Password, name)
    } else {
        reject_token(raw)?;
        return Ok(None);
    };
    Ok(Some((field, slug.to_owned())))
}

fn reject_token(text: &str) -> Result<(), StatusCode> {
    if text.contains("DECOY_") {
        Err(BAD)
    } else {
        Ok(())
    }
}
