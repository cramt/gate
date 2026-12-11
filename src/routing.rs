// Immutable lookup tables built from the generated site before the listeners start.
use crate::model::{AuthBackend, Host, Listener, Policy, Provider, Route, RouteMatch, Site, Text};
use anyhow::{ensure, Context, Result};
use http::HeaderValue;
use regex::{Captures, Regex};
use std::{cmp::Reverse, collections::HashMap, net::IpAddr};

#[derive(Clone)]
pub struct BoundHost {
    pub name: Text,
    pub host: &'static Host,
    pub public_port: u16,
    pub alt_svc: Option<HeaderValue>,
}

pub struct ListenerHosts(HashMap<Text, BoundHost>);

impl ListenerHosts {
    pub fn new(listener: &Listener, hosts: &'static [Host]) -> Result<Self> {
        let mut names = HashMap::new();
        for host in hosts
            .iter()
            .filter(|h| h.listeners.contains(&listener.name))
        {
            let port = url::Url::parse(host.origin)
                .with_context(|| format!("invalid public origin for {}", host.name))?
                .port_or_known_default()
                .context("missing public origin port")?;
            let alt_svc = if listener.http3 {
                Some(HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))?)
            } else {
                None
            };
            for name in std::iter::once(host.name).chain(host.aliases.iter().copied()) {
                let entry = BoundHost {
                    name,
                    host,
                    public_port: port,
                    alt_svc: alt_svc.clone(),
                };
                ensure!(
                    names.insert(name, entry).is_none(),
                    "duplicate hostname {name} on {}",
                    listener.name
                );
            }
        }
        Ok(Self(names))
    }

    pub fn find(&self, name: &str) -> Option<&BoundHost> {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.0.get(name.to_ascii_lowercase().as_str())
        } else {
            self.0.get(name)
        }
    }
}

pub struct Routing {
    pub hosts: HashMap<Text, RouteTable>,
    pub pools: HashMap<Text, usize>,
    pub policies: HashMap<Text, &'static Policy>,
    pub providers: HashMap<Text, &'static Provider>,
    networks: HashMap<Text, ipnet::IpNet>,
}

impl Routing {
    pub fn new(site: &'static Site) -> Result<Self> {
        let mut routing = Self {
            hosts: HashMap::new(),
            pools: site
                .pools
                .iter()
                .enumerate()
                .map(|(i, p)| (p.name, i))
                .collect(),
            policies: site.policies.iter().map(|p| (p.name, p)).collect(),
            providers: site.providers.iter().map(|p| (p.name, p)).collect(),
            networks: HashMap::new(),
        };
        for h in site.hosts {
            let mut table =
                RouteTable::new(h.routes).with_context(|| format!("routes for {}", h.name))?;
            for r in h.routes {
                if r.policy != "public" {
                    let policy = routing
                        .policies
                        .get(r.policy)
                        .context("unknown route policy")?;
                    if let AuthBackend::Oidc(name) = policy.backend {
                        table.login_provider = Some(
                            *routing
                                .providers
                                .get(name)
                                .context("unknown OIDC provider")?,
                        );
                    }
                }
                validate_headers(r)
                    .with_context(|| format!("headers for {} {}", h.name, r.path))?;
                for network in r.networks {
                    routing.networks.insert(
                        *network,
                        network.parse().with_context(|| {
                            format!("invalid client network {network} on {} {}", h.name, r.path)
                        })?,
                    );
                }
            }
            table.callbacks = site
                .providers
                .iter()
                .filter(|p| p.callback_origin == h.origin)
                .map(|p| (p.callback_path, p))
                .collect();
            routing.hosts.insert(h.name, table);
        }
        Ok(routing)
    }

    pub fn allowed(&self, r: &Route, ip: Option<IpAddr>) -> bool {
        r.networks.is_empty()
            || ip.is_some_and(|a| r.networks.iter().any(|n| self.networks[n].contains(&a)))
    }
}

fn validate_headers(r: &Route) -> Result<()> {
    for &(key, val) in r.req_headers.iter().chain(r.res_headers) {
        let k = http::HeaderName::from_bytes(key.as_bytes())?;
        http::HeaderValue::from_str(val)?;
        ensure!(
            !matches!(
                k.as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
                    | "set-cookie"
                    | "cookie"
            ) && !k.as_str().starts_with("x-gate-"),
            "reserved header {key}"
        );
    }
    Ok(())
}

#[derive(Default)]
pub struct RouteTable {
    pub login_provider: Option<&'static Provider>,
    pub callbacks: HashMap<Text, &'static Provider>,
    exact: HashMap<Text, &'static Route>,
    patterns: Vec<(Regex, &'static Route)>,
    prefixes: Vec<&'static Route>,
}

impl RouteTable {
    fn new(routes: &'static [Route]) -> Result<Self> {
        let mut table = Self::default();
        for r in routes {
            match r.matcher {
                RouteMatch::Exact => {
                    table.exact.insert(r.path, r);
                }
                RouteMatch::Regex => table.patterns.push((Regex::new(r.path)?, r)),
                RouteMatch::Prefix => table.prefixes.push(r),
            }
        }
        table.prefixes.sort_by_key(|r| Reverse(r.path.len()));
        Ok(table)
    }

    pub fn select<'p>(&self, path: &'p str) -> Option<(&'static Route, Option<Captures<'p>>)> {
        let allowed = |r: &Route| !r.exclude.iter().any(|s| path.starts_with(s));
        if let Some(&r) = self.exact.get(path) {
            if allowed(r) {
                return Some((r, None));
            }
        }
        for (pattern, r) in &self.patterns {
            if allowed(r) {
                if let Some(caps) = pattern.captures(path) {
                    return Some((r, Some(caps)));
                }
            }
        }
        self.prefixes
            .iter()
            .copied()
            .find(|r| {
                path.strip_prefix(r.path).is_some_and(|rest| {
                    rest.is_empty() || r.path.ends_with('/') || rest.starts_with('/')
                }) && allowed(r)
            })
            .map(|r| (r, None))
    }
}

// Configured Nix packages run this Cargo test in their build sandbox. It only
// examines compiled data, so deployment certificates and secrets can stay offline.
#[cfg(test)]
#[test]
fn configured_routing_tables_compile() -> Result<()> {
    let site = &crate::site::SITE;
    for listener in site.listeners {
        ListenerHosts::new(listener, site.hosts)?;
    }
    Routing::new(site)?;
    for policy in site.policies {
        if let AuthBackend::Forward { check, .. } = policy.backend {
            crate::routes::check_url(check)
                .with_context(|| format!("forward-auth policy {}", policy.name))?;
        }
    }
    Ok(())
}
