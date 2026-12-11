// The generated site owns the indexes. Only parsed values such as HTTP
// headers, regexes and IP networks need runtime storage.
use crate::{
    index::{Hit, RouteId, Routes},
    model::{AuthBackend, Host, HostId, Listener, Provider, Route, RouteMatch, Site, Text},
};
use anyhow::{ensure, Context, Result};
use http::HeaderValue;
use regex::{Captures, Regex};
use std::net::IpAddr;

#[derive(Clone)]
pub struct BoundHost {
    pub name: Text,
    pub id: HostId,
    pub host: &'static Host,
    pub public_port: u16,
    pub alt_svc: Option<HeaderValue>,
}

pub struct ListenerHosts {
    names: &'static [(Text, HostId)],
    resolved: Box<[BoundHost]>,
}

impl ListenerHosts {
    pub fn new(listener: &Listener, hosts: &'static [Host]) -> Result<Self> {
        let names = listener.names;
        ensure!(
            names.windows(2).all(|w| w[0].0 < w[1].0),
            "unsorted or duplicate names on {}",
            listener.name
        );
        let mut resolved = Vec::with_capacity(names.len());
        for &(name, id) in names {
            let host = &hosts[id.0];
            let port = url::Url::parse(host.origin)
                .with_context(|| format!("invalid public origin for {}", host.name))?
                .port_or_known_default()
                .context("missing public origin port")?;
            let alt_svc = if listener.http3 {
                Some(HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))?)
            } else {
                None
            };
            resolved.push(BoundHost {
                name,
                id,
                host,
                public_port: port,
                alt_svc,
            });
        }
        Ok(Self {
            names,
            resolved: resolved.into_boxed_slice(),
        })
    }

    pub fn find(&self, name: &str) -> Option<&BoundHost> {
        let lower;
        let key = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = name.to_ascii_lowercase();
            lower.as_str()
        } else {
            name
        };
        let i = self
            .names
            .binary_search_by_key(&key, |&(name, _)| name)
            .ok()?;
        Some(&self.resolved[i])
    }
}

pub struct Routing {
    pub hosts: Box<[RouteTable]>,
    networks: Box<[ipnet::IpNet]>,
}

impl Routing {
    pub fn new(site: &'static Site) -> Result<Self> {
        let networks = site
            .networks
            .iter()
            .map(|s| {
                s.parse()
                    .with_context(|| format!("invalid client network {s}"))
            })
            .collect::<Result<_>>()?;
        let hosts = site
            .hosts
            .iter()
            .map(|host| {
                RouteTable::new(site, host).with_context(|| format!("routes for {}", host.name))
            })
            .collect::<Result<_>>()?;
        Ok(Self { hosts, networks })
    }

    pub fn allowed(&self, r: &Route, ip: Option<IpAddr>) -> bool {
        r.networks.is_empty()
            || ip.is_some_and(|a| r.networks.iter().any(|n| self.networks[n.0].contains(&a)))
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

pub struct RouteTable {
    pub login_provider: Option<&'static Provider>,
    routes: &'static Routes,
    patterns: Vec<(Regex, RouteId)>,
}

impl RouteTable {
    fn new(site: &'static Site, host: &'static Host) -> Result<Self> {
        let mut patterns = Vec::new();
        let mut login_provider = None;
        for (i, route) in host.routes.all.iter().enumerate() {
            validate_headers(route).with_context(|| format!("headers for {}", route.path))?;
            if let Some(id) = route.policy {
                if let AuthBackend::Oidc(provider) = site.policies[id.0].backend {
                    login_provider = Some(&site.providers[provider.0]);
                }
            }
            if route.matcher == RouteMatch::Regex {
                patterns.push((Regex::new(route.path)?, RouteId(i.try_into()?)));
            }
        }
        Ok(Self {
            login_provider,
            routes: &host.routes,
            patterns,
        })
    }

    pub fn select<'p>(&self, path: &'p str) -> Option<(RouteId, Option<Captures<'p>>)> {
        // One walk returns an exact winner or the best prefix fallback.
        // Ordered regexes can override a prefix, but never an exact match.
        let fallback = match self.routes.lookup(path) {
            Hit::Exact(id) => return Some((id, None)),
            Hit::Prefix(id) => Some((id, None)),
            Hit::Miss => None,
        };
        for (pattern, id) in &self.patterns {
            let r = self.routes.route(*id);
            if !r.excluded(path) {
                if let Some(caps) = pattern.captures(path) {
                    return Some((*id, Some(caps)));
                }
            }
        }
        fallback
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
