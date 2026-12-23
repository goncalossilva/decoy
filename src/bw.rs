use std::{
    env, fs,
    net::IpAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hudsucker::hyper::Uri;
use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

use crate::{open_secret, origin::Origin, read_secret};

const OFFICIAL_SERVER: &str = "https://vault.bitwarden.com";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const EMAIL_FILE: &str = "DECOY_BW_EMAIL_FILE";
const CLIENT_ID_FILE: &str = "DECOY_BW_CLIENTID_FILE";
const CLIENT_SECRET_FILE: &str = "DECOY_BW_CLIENTSECRET_FILE";

pub struct Bw {
    appdata: AppData,
    session: String,
}

pub struct Login {
    pub id: String,
    pub name: String,
    pub uris: Vec<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub has_totp: bool,
}

impl Bw {
    pub async fn open(state: &Path) -> Result<Self, &'static str> {
        let server = match env::var("DECOY_BW_SERVER") {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => OFFICIAL_SERVER.to_owned(),
            Err(_) => return Err("invalid DECOY_BW_SERVER"),
        };
        let server = validate_server(&server).ok_or("invalid DECOY_BW_SERVER")?;
        let password_file =
            env::var("DECOY_BW_PASSWORD_FILE").map_err(|_| "missing DECOY_BW_PASSWORD_FILE")?;
        open_secret(&password_file)?;
        let mut bw = Self {
            appdata: AppData::new(state)?,
            session: String::new(),
        };

        // The fresh CLI defaults to the US cloud, which uses separate API/identity hosts.
        if !server.eq_ignore_ascii_case(OFFICIAL_SERVER) {
            bw.run(
                &["config", "server", &server, "--nointeraction"],
                &[],
                None,
                "bw server configuration failed",
            )
            .await?;
        }
        match (
            env::var_os(EMAIL_FILE).is_some(),
            env::var_os(CLIENT_ID_FILE).is_some(),
            env::var_os(CLIENT_SECRET_FILE).is_some(),
        ) {
            (false, true, true) => {
                let client_id = read_secret(CLIENT_ID_FILE)?;
                let client_secret = read_secret(CLIENT_SECRET_FILE)?;
                bw.run(
                    &["login", "--apikey", "--nointeraction"],
                    &[
                        ("BW_CLIENTID", &client_id),
                        ("BW_CLIENTSECRET", &client_secret),
                    ],
                    None,
                    "bw API key login failed",
                )
                .await?;
            }
            (true, false, false) => {
                // The CLI has no email-file flag. Feed its email prompt, then close stdin.
                let mut email = read_secret(EMAIL_FILE)?;
                email.push('\n');
                bw.run(
                    &["login", "--passwordfile", &password_file, "--raw"],
                    &[],
                    Some(email.as_bytes()),
                    "bw email login failed",
                )
                .await?;
            }
            _ => return Err("configure either bw email or both bw API key secret files"),
        }
        let unlocked = bw
            .run(
                &[
                    "unlock",
                    "--passwordfile",
                    &password_file,
                    "--raw",
                    "--nointeraction",
                ],
                &[],
                None,
                "bw unlock failed",
            )
            .await?;
        let session = std::str::from_utf8(&unlocked)
            .map_err(|_| "invalid bw session")?
            .trim_end_matches(['\r', '\n']);
        if session.is_empty() || !session.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid bw session");
        }
        session.clone_into(&mut bw.session);
        Ok(bw)
    }

    pub async fn sync(&mut self) -> Result<Vec<Login>, &'static str> {
        self.run(
            &["sync", "--force", "--nointeraction"],
            &[],
            None,
            "bw sync failed",
        )
        .await?;
        let raw = self
            .run(
                &["list", "items", "--raw", "--nointeraction"],
                &[],
                None,
                "bw list failed",
            )
            .await?;
        let entries: Vec<Item> =
            serde_json::from_slice(&raw).map_err(|_| "invalid bw item list")?;
        entries
            .into_iter()
            .filter(|item| {
                item.kind == 1 && item.deleted_date.is_none() && item.archived_date.is_none()
            })
            .map(|item| {
                let login = item.login.ok_or("missing bw login data")?;
                Ok(Login {
                    id: item.id,
                    name: item.name,
                    uris: login
                        .uris
                        .unwrap_or_default()
                        .into_iter()
                        // Bitwarden URI match type 5 is Never. Unknown modes cannot grant access.
                        .filter(|u| matches!(u.r#match, None | Some(0..=4)))
                        .filter_map(|u| u.uri)
                        .collect(),
                    username: login.username,
                    password: login.password,
                    has_totp: login.totp.is_some_and(|seed| !seed.trim().is_empty()),
                })
            })
            .collect()
    }

    pub async fn create(
        &mut self,
        name: &str,
        uri: &str,
        username: &str,
        password: &str,
    ) -> Result<(), &'static str> {
        let item = json!({
            "type": 1,
            "name": name,
            "favorite": false,
            "login": { "uris": [{ "uri": uri, "match": null }], "username": username, "password": password },
        });
        let payload =
            STANDARD.encode(serde_json::to_vec(&item).map_err(|_| "cannot encode bw item")?);
        self.run(
            &["create", "item", "--raw", "--nointeraction"],
            &[],
            Some(payload.as_bytes()),
            "bw create failed",
        )
        .await?;
        Ok(())
    }

    pub async fn totp(&mut self, id: &str) -> Result<String, &'static str> {
        // bw interprets any argument that is not shaped like a GUID as a search term.
        if id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
        {
            return Err("invalid bw item id");
        }
        let raw = self
            .run(
                &["get", "totp", id, "--raw", "--nointeraction"],
                &[],
                None,
                "bw TOTP lookup failed",
            )
            .await?;
        let code = std::str::from_utf8(&raw)
            .map_err(|_| "invalid bw TOTP code")?
            .trim_end_matches(['\r', '\n']);
        if !(6..=8).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid bw TOTP code");
        }
        Ok(code.to_owned())
    }

    async fn run(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
        input: Option<&[u8]>,
        failure: &'static str,
    ) -> Result<Vec<u8>, &'static str> {
        let dir = &self.appdata.0;
        let mut command = Command::new("bw");
        command
            .args(args)
            .env_clear()
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("BITWARDENCLI_APPDATA_DIR", dir)
            .envs(extra_env.iter().copied())
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for name in ["PATH", "NODE_EXTRA_CA_CERTS"] {
            if let Some(value) = env::var_os(name) {
                command.env(name, value);
            }
        }
        if !self.session.is_empty() {
            command.env("BW_SESSION", &self.session);
        }
        let limit = if args[0] == "list" {
            16 * 1024 * 1024
        } else {
            64 * 1024
        };
        timeout(COMMAND_TIMEOUT, async {
            let mut child = command.spawn().map_err(|_| "cannot start bw")?;
            if let Some(input) = input {
                let mut stdin = child.stdin.take().ok_or(failure)?;
                stdin.write_all(input).await.map_err(|_| failure)?;
            }
            let mut output = Vec::new();
            child
                .stdout
                .take()
                .ok_or(failure)?
                .take(limit + 1)
                .read_to_end(&mut output)
                .await
                .map_err(|_| failure)?;
            if output.len() as u64 > limit {
                let _ = child.kill().await;
                return Err("bw output too large");
            }
            // CLI output can contain credentials even when the command fails.
            if !child.wait().await.map_err(|_| failure)?.success() {
                return Err(failure);
            }
            Ok(output)
        })
        .await
        .map_err(|_| "bw command timed out")?
    }
}

fn validate_server(raw: &str) -> Option<String> {
    if raw.contains(['\\', '#', '?'])
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let uri: Uri = raw.parse().ok()?;
    let origin = Origin::from_authority(uri.authority()?)?;
    let host = origin.host.trim_matches(['[', ']']);
    let loopback = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    match uri.scheme_str()? {
        "https" => (),
        "http" if loopback => (),
        _ => return None,
    }
    Some(uri.to_string().trim_end_matches('/').to_owned())
}

struct AppData(PathBuf);

impl AppData {
    fn new(state: &Path) -> Result<Self, &'static str> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| "cannot generate bw appdata name")?;
        let path = state
            .canonicalize()
            .map_err(|_| "cannot resolve state directory")?
            .join(format!("bw-{:032x}", u128::from_be_bytes(random)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| "cannot create bw appdata")?;
        Ok(Self(path))
    }
}

impl Drop for AppData {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    kind: u8,
    id: String,
    name: String,
    deleted_date: Option<String>,
    archived_date: Option<String>,
    login: Option<ItemLogin>,
}

#[derive(Deserialize)]
struct ItemLogin {
    uris: Option<Vec<ItemUri>>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
}

#[derive(Deserialize)]
struct ItemUri {
    uri: Option<String>,
    r#match: Option<u8>,
}

#[cfg(test)]
mod tests {
    use super::validate_server;

    #[test]
    fn server_requires_https_except_on_loopback() {
        for valid in [
            "https://vault.example/sub",
            "http://localhost",
            "http://127.0.0.1:8080",
            "http://[::1]",
        ] {
            assert_eq!(validate_server(valid).as_deref(), Some(valid));
        }
        assert_eq!(
            validate_server("HTTPS://vault.example/").as_deref(),
            Some("https://vault.example")
        );
        for invalid in [
            "http://remote.example",
            "http://localhost.example",
            "http://192.0.2.1",
            "https://user@vault.example",
            "https://bad host",
            "https://vault.example\n",
            "https://vault.example:65536",
            "ftp://localhost",
            "https:/vault.example",
            "https://vault.example?x",
        ] {
            assert!(validate_server(invalid).is_none(), "{invalid:?}");
        }
    }
}
