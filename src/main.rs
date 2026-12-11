mod auth;
mod index;
mod model;
mod plain;
mod proxy;
mod quic;
mod ready;
mod routes;
mod routing;
mod site;
mod tls;
use anyhow::{ensure, Result};
use model::{Action, RouteMatch};
use pingora::{
    listeners::{tls::TlsSettings, TcpSocketOptions},
    proxy::http_proxy_service,
    server::{configuration::ServerConf, Server},
};
use routing::ListenerHosts;
use site::SITE;
use std::sync::Arc;
fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match std::env::args().nth(1).as_deref().unwrap_or("serve") {
        "describe" => {
            use sha2::{Digest, Sha256};
            println!(
                "site sha256 {:x}",
                Sha256::digest(include_bytes!("site.rs"))
            );
            for l in SITE.listeners {
                println!("listener {} {:?}", l.name, l.binds);
            }
            for h in SITE.hosts {
                println!("host {} {}", h.name, h.origin);
                for r in h.routes.all {
                    let action = match &r.action {
                        Action::Proxy { pool, .. } => format!("proxy {}", SITE.pools[pool.0].name),
                        Action::Redirect { status, target } => {
                            format!("redirect {status} {target}")
                        }
                        Action::File(file) => format!("file {}", file.root),
                        Action::Return(status) => format!("return {status}"),
                    };
                    let matcher = match r.matcher {
                        RouteMatch::Regex => "regex",
                        RouteMatch::Exact => "exact",
                        RouteMatch::Prefix => "prefix",
                    };
                    let policy = r.policy.map_or("public", |id| SITE.policies[id.0].name);
                    println!("  {matcher} {} -> {action} [{policy}]", r.path);
                }
            }
            return Ok(());
        }
        "status" => return tls::command(b'S'),
        "reload-certificates" => return tls::command(b'R'),
        "serve" => (),
        _ => anyhow::bail!("expected serve, describe, status or reload-certificates"),
    }
    ensure!(
        !SITE.listeners.is_empty(),
        "build a configured Gate with the NixOS module"
    );
    let mut conf = ServerConf::default();
    conf.max_retries = 4; // total connection attempts across resolved addresses
    conf.threads = std::thread::available_parallelism()?.get().min(16);
    conf.grace_period_seconds = Some(5);
    conf.graceful_shutdown_timeout_seconds = Some(30);
    let mut srv = Server::new_with_opt_and_conf(None, conf);
    srv.bootstrap();
    let cache = Arc::new(tls::Certificates::default());
    if let Err(e) = cache.refresh() {
        log::warn!("{e}")
    }
    cache.control()?;
    let auth = auth::Auth::open()?;
    let rules = routes::Rules::load()?;
    for l in SITE.listeners {
        let hosts = Arc::new(ListenerHosts::new(l, SITE.hosts)?);
        let mut service = http_proxy_service(
            &srv.configuration,
            proxy::Gateway::new(l, hosts.clone(), auth.clone(), false, rules.clone()),
        );
        if l.redirect_plain {
            service
                .endpoints()
                .set_pre_tls_callback(Arc::new(plain::Redirect(hosts.clone())));
        }
        for address in l.binds {
            let addr: std::net::SocketAddr = address.parse()?;
            let mut opt = TcpSocketOptions::default();
            if addr.is_ipv6() {
                opt.ipv6_only = Some(true);
            }
            if l.https {
                let mut settings =
                    TlsSettings::with_callbacks(Box::new(tls::Handshake(hosts.clone())))?;
                settings.set_cert_resolver(Arc::new(tls::Resolver(cache.clone(), hosts.clone())));
                settings.enable_h2();
                service.add_tls_with_settings(address, Some(opt), settings);
            } else {
                service.add_tcp_with_settings(address, opt);
            }
        }
        srv.add_service(service);
        if l.http3 {
            let path = quic::socket(l);
            let mut inner = http_proxy_service(
                &srv.configuration,
                proxy::Gateway::new(l, hosts.clone(), auth.clone(), true, rules.clone()),
            );
            inner.add_uds(
                path.to_str().unwrap(),
                Some(std::os::unix::fs::PermissionsExt::from_mode(0o600)),
            );
            srv.add_service(inner);
            quic::start(l, cache.clone(), hosts, path)?;
        }
    }
    ready::notify()?;
    srv.run_forever()
}
