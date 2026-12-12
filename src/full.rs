mod api;
mod egress;
mod config;
mod dns;
mod geoip;
mod inbound;
mod ip_device;
mod outbound;
mod provider;
mod route;
mod tun;

use std::env;
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use api::ApiState;
use config::AuthCredential;
use dns::{DnsListener, DnsResolver};
use geoip::GeoIpDb;
use inbound::{ConnectionTracker, Inbound};
use outbound::OutboundManager;
use route::Router;

const EXAMPLE: &str = include_str!("../avenroute.example.toml");

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    #[cfg(windows)]
    if args.as_slice() == ["--recover-tun"] || args.as_slice() == ["--recover-tun","--force"] {
        match tun::recover_windows(args.len()==2) {
            Ok(n)=>println!("TUN-RECOVERED {n}"),
            Err(e)=>{println!("TUN-RECOVERED-FAILED {e}"); return Err(e.into());}
        }
        return Ok(());
    }
    let check_only = args.first().is_some_and(|arg| arg == "--check");
    let config_path: Option<PathBuf> = match args.as_slice() {
        [] => None,
        [arg] if arg == "--version" || arg == "-v" => {
            println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        [arg] if arg == "--help" || arg == "-h" => {
            println!(
                "usage: avenroute [-f FILE | --check FILE | FILE]\n\
                 Supports Mihomo/Clash YAML (.yaml/.yml) and legacy AvenRoute TOML (.toml).\n\
                 Omit the config path to use the built-in example."
            );
            return Ok(());
        }
        [flag, path] if matches!(flag.as_str(), "-f" | "--config" | "--check") => Some(PathBuf::from(path)),
        [path] if !check_only => Some(PathBuf::from(path)),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: avenroute [-f FILE | --check FILE | FILE]",
            )
            .into());
        }
    };

    let base_dir = config_path
        .as_deref()
        .and_then(|p| p.parent())
        .map(PathBuf::from);
    let source = match &config_path {
        Some(path) => std::fs::read_to_string(path)?,
        None => EXAMPLE.to_owned(),
    };

    let cfg = config::load_config(config_path.as_deref(), &source)?;
    #[cfg(windows)]
    let tun_enabled = match env::var("AVENROUTE_TUN_ENABLE").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        _ => cfg.tun.enable,
    };
    #[cfg(not(windows))]
    let tun_enabled = cfg.tun.enable;
    if cfg.mixed.is_none() && cfg.socks5.is_none() && cfg.http_connect.is_none()
        && cfg.redir.is_none() && !tun_enabled && !(cfg.dns.enable && cfg.dns.listen.is_some())
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "no inbound configured: specify mixed-port, socks-port, port, redir-port, DNS or TUN").into());
    }
    for warning in &cfg.warnings {
        eprintln!("[warn] {warning}");
    }

    if let Some(addr) = cfg.external_controller {
        api::validate_bind(addr, cfg.secret.as_deref())?;
    }

    // Load providers (proxy-providers & rule-providers)
    let providers = provider::load_all_providers(
        &cfg.proxy_providers,
        &cfg.rule_providers,
        base_dir.as_deref(),
        cfg.strict_routing,
        check_only,
    )
    .await?;
    let policy_warnings = cfg.validate_policy_outbounds(&providers.proxy_sets)?;
    for warning in &policy_warnings {
        eprintln!("[warn] {warning}");
    }
    for warning in &providers.warnings {
        eprintln!("[warn] {warning}");
    }

    let dns = Arc::new(DnsResolver::with_domain_sets(
        &cfg.dns,
        &providers.rule_sets,
        base_dir.as_deref(),
    ));
    for warning in &dns.warnings {
        eprintln!("[warn] {warning}");
    }
    let geoip = Arc::new(GeoIpDb::load(cfg.mmdb_path.as_deref(), base_dir.as_deref()));
    if let Some(mmdb) = geoip.loaded_path() {
        eprintln!("[info] loaded GeoIP database: {}", mmdb.display());
    }

    let global_target = if cfg
        .proxy_groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case("GLOBAL"))
    {
        "GLOBAL".to_owned()
    } else if let Some(first_group) = cfg.proxy_groups.first() {
        first_group.name.clone()
    } else {
        cfg.default_target.clone()
    };

    #[cfg(windows)]
    let mut capture_warnings = Vec::<String>::new();
    #[cfg(windows)]
    if tun_enabled {
        tun::validate_capture(&cfg, providers.proxy_sets.values().flatten()).await?;
        if !cfg.tun.route_addresses.is_empty() {
            if !check_only { egress::enable()?; }
            if cfg.rules.iter().any(|r|match r{
                config::RawRule::Mrs(_)=>false,
                config::RawRule::Structured{kind,target,..}=>matches!(kind.to_ascii_uppercase().as_str(),"GEOIP"|"GEOSITE") && target.eq_ignore_ascii_case("DIRECT"),
                config::RawRule::Mihomo(s)=>{let mut it=s.split(',').map(str::trim);
                    matches!(it.next().unwrap_or_default().to_ascii_uppercase().as_str(),"GEOIP"|"GEOSITE") && it.nth(1).is_some_and(|t|t.eq_ignore_ascii_case("DIRECT"))}
            }){
                let note = if check_only { "未打开网卡" } else { "已启用出站绑定" };
                let message = format!("无法静态校验 GEOIP/GEOSITE→DIRECT 与捕获网段的冲突（{note}）");
                eprintln!("[warn] {message}");
                capture_warnings.push(message);
            }
        }
    }
    // A check still loads providers and compiles the complete routing policy.
    async fn bind_tcp(addr: Option<std::net::SocketAddr>, check: bool) -> io::Result<Option<TcpListener>> {
        match addr {
            Some(addr) if !check => TcpListener::bind(addr).await.map(Some),
            _ => Ok(None),
        }
    }
    let socks_listener = bind_tcp(cfg.socks5, check_only).await?;
    let http_listener = bind_tcp(cfg.http_connect, check_only).await?;
    let mixed_listener = bind_tcp(cfg.mixed, check_only).await?;
    let redir_listener = bind_tcp(cfg.redir, check_only).await?;
    let api_listener = bind_tcp(cfg.external_controller, check_only).await?;

    let mut blocked_local_ports = Vec::new();
    if let Some(l) = &redir_listener {
        blocked_local_ports.push(l.local_addr()?.port());
        println!("Redir listening on {}", l.local_addr()?);
    }
    let dns_listener = if check_only { None } else { DnsListener::bind(&cfg.dns).await? };
    if let Some(l) = &dns_listener {
        blocked_local_ports.push(l.local_addr()?.port());
    }
    let socks_port = if let Some(l) = &socks_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    let http_port = if let Some(l) = &http_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    let mixed_port = if let Some(l) = &mixed_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    if let Some(l) = &api_listener {
        blocked_local_ports.push(l.local_addr()?.port());
    }

    let sites = crate::route::Sites::load(&cfg, base_dir.as_deref(), &providers.rule_sets);
    let outbounds = Arc::new(OutboundManager::new(
        cfg.proxies,
        &providers.proxy_sets,
        cfg.proxy_groups,
        Arc::clone(&dns),
        blocked_local_ports.clone(),
    ));
    for warning in &outbounds.warnings {
        eprintln!("[warn] {warning}");
    }

    let router = Arc::new(Router::new(
        cfg.rules,
        &providers.rule_sets,
        cfg.default_target,
        global_target,
        cfg.mode,
        Arc::clone(&outbounds),
        geoip,
        cfg.strict_routing, sites,
    )?);
    for warning in &router.warnings {
        eprintln!("[warn] {warning}");
    }

    let mut all_warnings = cfg.warnings;
    all_warnings.extend(policy_warnings);
    #[cfg(windows)]
    all_warnings.extend(capture_warnings);
    all_warnings.extend(dns.warnings.clone());
    all_warnings.extend(providers.warnings);
    all_warnings.extend(outbounds.warnings.clone());
    all_warnings.extend(router.warnings.clone());

    if check_only {
        println!("OK {} ({} warnings)", cfg.source_format, all_warnings.len());
        return Ok(());
    }
    let shared_router = Arc::new(RwLock::new(Arc::clone(&router)));
    let tracker = Arc::new(ConnectionTracker::new());
    let auth: Arc<[AuthCredential]> = cfg.authentication.into();
    let slots = Arc::new(Semaphore::new(cfg.max_connections));

    // Get a usable Wintun session before announcing listener readiness.
    #[cfg(windows)]
    let prepared_tun = tun_enabled.then(|| tun::WindowsTun::open(&cfg.tun)).transpose()?;

    println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
    if let Some(l) = &socks_listener {
        println!("SOCKS5 {}", l.local_addr()?);
    }
    if let Some(l) = &http_listener {
        println!("HTTP CONNECT {}", l.local_addr()?);
    }
    if let Some(l) = &mixed_listener {
        println!("MIXED {}", l.local_addr()?);
    }
    if let Some(l) = &dns_listener {
        println!("DNS {}", l.local_addr()?);
    }
    if let Some(l) = &api_listener {
        println!("API {}", api::bind_info(l.local_addr()?));
    }

    let health_check_reload = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(run_health_checks(
        Arc::clone(&shared_router),
        Arc::clone(&health_check_reload),
    ));

    let mut servers = JoinSet::new();
    #[cfg(windows)]
    if let Some(tun) = prepared_tun {
        servers.spawn(tun.serve(cfg.tun.clone(), Arc::clone(&shared_router)));
    }
    #[cfg(not(windows))]
    if cfg.tun.enable {
        servers.spawn(tun::start_tun(cfg.tun.clone(), Arc::clone(&shared_router)));
    }

    if let Some(l) = dns_listener {
        let r = Arc::clone(&shared_router);
        servers.spawn(async move { l.serve(r).await });
    }
    if let Some(l) = socks_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Socks5, r, s, a, t).await });
    }
    if let Some(l) = http_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Http, r, s, a, t).await });
    }
    if let Some(l) = mixed_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Mixed, r, s, a, t).await });
    }
    if let Some(l) = redir_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Redir, r, s, a, t).await });
    }
    if let Some(l) = api_listener {
        let state = Arc::new(ApiState {
            router: Arc::clone(&shared_router),
            health_check_reload,
            tracker: Arc::clone(&tracker),
            secret: cfg.secret,
            allow_lan: cfg.allow_lan,
            mixed_port,
            socks_port,
            http_port,
            source_format: RwLock::new(cfg.source_format),
            warnings: RwLock::new(all_warnings),
            blocked_local_ports,
        });
        servers.spawn(async move { api::serve(l, state).await });
    }

    let result: Result<(), Box<dyn Error>> = tokio::select! {
        result = servers.join_next() => match result {
            Some(Ok(result)) => result.map_err(Into::into),
            Some(Err(error)) => Err(error.into()),
            None => Ok(()),
        },
        result = wait_for_shutdown() => result.map_err(Into::into),
    };
    // Dropping the TUN task wakes Wintun's blocking reader before runtime exit.
    servers.shutdown().await;
    result
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (mut close, mut logoff, mut shutdown) = (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
        tokio::select! {
            _ = close.recv() => Ok(()),
            _ = logoff.recv() => Ok(()),
            _ = shutdown.recv() => Ok(()),
            result = wait_for_stop() => result,
        }
    }
    #[cfg(not(windows))]
    wait_for_stop().await
}

async fn wait_for_stop() -> std::io::Result<()> {
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("AVENROUTE_STOP_FILE") {
        let path = std::path::PathBuf::from(path);
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        return tokio::select! {
            signal = tokio::signal::ctrl_c() => signal,
            _ = async {
                loop {
                    interval.tick().await;
                    if path.is_file() {
                        break;
                    }
                }
            } => Ok(()),
        };
    }
    tokio::signal::ctrl_c().await
}

async fn run_health_checks(
    shared_router: Arc<RwLock<Arc<Router>>>,
    reload: Arc<tokio::sync::Notify>,
) {
    loop {
        let outbounds = match shared_router.read() {
            Ok(router) => Arc::clone(router.outbounds()),
            Err(_) => return,
        };
        tokio::select! {
            biased;
            _ = reload.notified() => {},
            _ = outbounds.run_auto_checks() => return,
        }
    }
}

async fn serve_inbound(
    listener: TcpListener,
    inbound: Inbound,
    shared_router: Arc<RwLock<Arc<Router>>>,
    slots: Arc<Semaphore>,
    auth: Arc<[AuthCredential]>,
    tracker: Arc<ConnectionTracker>,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            eprintln!("[warn] max_connections limit reached; dropping incoming connection");
            continue;
        };
        let router = shared_router.read().unwrap().clone();
        let auth = Arc::clone(&auth);
        let tracker = Arc::clone(&tracker);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = inbound::handle(stream, inbound, &router, &auth, &tracker).await {
                eprintln!("Connection ended: {error}");
            }
        });
    }
}
