//! Pingora creates one runtime per registered service. Register the whole
//! ingress once, keeping each listener's proxy and transport settings intact.
use crate::{auth, plain, proxy, quic, routes, routing::ListenerHosts, site::SITE, tls};
use anyhow::Result;
use async_trait::async_trait;
use pingora::{
    listeners::{tls::TlsSettings, TcpSocketOptions},
    proxy::{http_proxy_service_with_name, HttpProxy},
    server::{configuration::ServerConf, ListenFds, ShutdownWatch},
    services::{listening, Service},
};
use std::sync::Arc;
use tokio::task::JoinSet;

pub struct Ingress(Vec<listening::Service<HttpProxy<proxy::Gateway>>>);

impl Ingress {
    pub fn new(conf: &Arc<ServerConf>) -> Result<Self> {
        let cache = Arc::new(tls::Certificates::default());
        if let Err(e) = cache.refresh() {
            log::warn!("{e}")
        }
        cache.control()?;
        let auth = auth::Auth::open()?;
        let rules = routes::Rules::load()?;
        let mut services = Vec::new();
        for l in SITE.listeners {
            let hosts = Arc::new(ListenerHosts::new(l, SITE.hosts)?);
            let mut service = http_proxy_service_with_name(
                conf,
                proxy::Gateway::new(l, hosts.clone(), auth.clone(), false, rules.clone()),
                l.name,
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
                    settings
                        .set_cert_resolver(Arc::new(tls::Resolver(cache.clone(), hosts.clone())));
                    settings.enable_h2();
                    service.add_tls_with_settings(address, Some(opt), settings);
                } else {
                    service.add_tcp_with_settings(address, opt);
                }
            }
            services.push(service);
            if l.http3 {
                let path = quic::socket(l);
                let mut inner = http_proxy_service_with_name(
                    conf,
                    proxy::Gateway::new(l, hosts.clone(), auth.clone(), true, rules.clone()),
                    &format!("{} HTTP/3 bridge", l.name),
                );
                inner.add_uds(
                    path.to_str().unwrap(),
                    Some(std::os::unix::fs::PermissionsExt::from_mode(0o600)),
                );
                services.push(inner);
                quic::start(l, cache.clone(), hosts, path)?;
            }
        }
        Ok(Self(services))
    }
}

#[async_trait]
impl Service for Ingress {
    fn name(&self) -> &str {
        "Gate ingress"
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        // Pingora needs the complete set before cleaning up inherited sockets.
        let mut addresses = Vec::new();
        for service in &self.0 {
            addresses.extend(service.listen_addresses()?);
        }
        Some(addresses)
    }

    async fn start_service(
        &mut self,
        fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        let mut tasks = JoinSet::new();
        for mut service in self.0.drain(..) {
            let fds = fds.clone();
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                service.start_service(fds, shutdown, listeners_per_fd).await;
                service.name().to_owned()
            });
        }

        // A failed bind panics inside Pingora's listening service. Propagate
        // failure to systemd even if the other listeners are still accepting.
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(_) if *shutdown.borrow() => continue,
                Ok(name) => log::error!("listener {name} stopped before shutdown"),
                Err(err) => log::error!("listener task failed: {err}"),
            }
            std::process::exit(1);
        }
    }
}
