mod api;
mod bw;
mod ca;
mod origin;
mod proxy;
mod rewrite;
mod vault;
mod wire;

use std::{
    env,
    fs::File,
    io::Read,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, signal::unix};
use vault::Vault;

type SharedVault = Arc<Vault>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = PathBuf::from(env::var_os("DECOY_STATE_DIR").unwrap_or_else(|| ".decoy".into()));
    let token = read_secret("DECOY_API_TOKEN_FILE")?;
    if token.len() < 32 || !token.bytes().all(|c| c.is_ascii_graphic()) {
        return Err("expected a random API token of at least 32 visible ASCII characters".into());
    }
    let seconds = env::var("DECOY_SYNC_SECONDS")
        .unwrap_or_else(|_| "30".into())
        .parse()?;
    if !(1..=300).contains(&seconds) {
        return Err("DECOY_SYNC_SECONDS must be between 1 and 300".into());
    }
    let ca = ca::load(&state)?;
    let bw = bw::Bw::open(&state).await?;
    let vault = Arc::new(Vault::new(bw, Duration::from_secs(seconds)));
    vault.snapshot().await?;
    let proxy = listen("DECOY_PROXY_ADDR", "127.0.0.1:8080").await?;
    let api = listen("DECOY_API_ADDR", "127.0.0.1:8081").await?;
    let mut stop = unix::signal(unix::SignalKind::terminate())?;
    tokio::select! {
        result = proxy::serve(proxy, vault.clone(), ca) => result?,
        result = api::serve(api, vault, token) => result?,
        _ = stop.recv() => (),
        _ = tokio::signal::ctrl_c() => (),
    }
    Ok(())
}

async fn listen(name: &str, default: &str) -> Result<TcpListener, Box<dyn std::error::Error>> {
    let addr: SocketAddr = env::var(name).unwrap_or_else(|_| default.into()).parse()?;
    Ok(TcpListener::bind(addr).await?)
}

fn open_secret(path: impl AsRef<Path>) -> Result<File, &'static str> {
    let file = File::open(path).map_err(|_| "cannot open secret file")?;
    let meta = file.metadata().map_err(|_| "cannot inspect secret file")?;
    if !meta.is_file() || meta.mode() & 0o027 != 0 {
        return Err("expected a private regular secret file (0600 or 0640)");
    }
    Ok(file)
}

fn read_secret(name: &str) -> Result<String, &'static str> {
    let path = env::var_os(name).ok_or("missing required secret file setting")?;
    let mut value = String::new();
    open_secret(path)?
        .read_to_string(&mut value)
        .map_err(|_| "cannot read secret file")?;
    value.truncate(value.trim_end_matches(['\r', '\n']).len());
    if value.is_empty() || value.contains(['\n', '\r', '\0']) {
        return Err("expected a non-empty, single-line secret file");
    }
    Ok(value)
}
