mod inbound;
mod route;

use std::env;
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use inbound::Inbound;
use route::{Action, Router, Rule};

const EXAMPLE: &str = include_str!("../avenroute.example.toml");
const CONNECTION_LIMIT: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socks5: SocketAddr,
    http_connect: SocketAddr,
    default_action: Action,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let config_path = args.next();
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: avenroute [config.toml]",
        )
        .into());
    }
    if config_path.as_deref().is_some_and(|arg| arg == "--version") {
        println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if config_path
        .as_deref()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!(
            "usage: avenroute [config.toml]\nOmit the config path to use the built-in example."
        );
        return Ok(());
    }
    let source = match config_path {
        Some(path) => std::fs::read_to_string(path)?,
        None => EXAMPLE.to_owned(),
    };
    let config: Config = toml::from_str(&source)?;
    if !config.socks5.ip().is_loopback() || !config.http_connect.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "listeners must bind to loopback",
        )
        .into());
    }
    let router = Arc::new(Router::new(config.rules, config.default_action)?);
    let socks = TcpListener::bind(config.socks5).await?;
    let http = TcpListener::bind(config.http_connect).await?;
    println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
    println!("SOCKS5 {}", socks.local_addr()?);
    println!("HTTP CONNECT {}", http.local_addr()?);

    let slots = Arc::new(Semaphore::new(CONNECTION_LIMIT));
    tokio::select! {
        result = serve(socks, Inbound::Socks5, &router, &slots) => result?,
        result = serve(http, Inbound::HttpConnect, &router, &slots) => result?,
        result = tokio::signal::ctrl_c() => result?,
    }
    Ok(())
}

async fn serve(
    listener: TcpListener,
    inbound: Inbound,
    router: &Arc<Router>,
    slots: &Arc<Semaphore>,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
            continue;
        };
        let router = Arc::clone(router);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = inbound::handle(stream, inbound, &router).await {
                eprintln!("Connection ended: {error}");
            }
        });
    }
}
