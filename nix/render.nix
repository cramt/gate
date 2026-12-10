{ lib, pkgs, cfg, certs }:
let
  q = s: if builtins.match ".*[[:cntrl:]].*" s != null then throw "gate: control character in string" else builtins.toJSON s;
  bool = lib.boolToString;
  arr = f: xs: "&[" + lib.concatMapStringsSep "," f xs + "]";
  named = f: attrs: arr (n: f n attrs.${n}) (builtins.attrNames attrs);
  listeners = named (n: v: ''Listener{name:${q n},https:${bool (v.protocol == "https")},http3:${bool v.http3},binds:${arr (a: q ((if lib.hasInfix ":" a then "[${a}]" else a)+":${toString v.port}")) v.addresses}}'') cfg.listeners;
  pools = named (n: v: ''Pool{name:${q n},sni:${q v.tls.serverName},ca:${q v.tls.caFile},authority:${q v.hostHeader},connect:${toString v.connectTimeoutSeconds},idle:${toString v.idleTimeoutSeconds},ws_idle:${toString v.websocketIdleTimeoutSeconds},endpoints:${arr (e: if e.unix != null then "Endpoint::Unix(${q e.unix})" else "Endpoint::Tcp(${q e.address},${toString e.port})") v.endpoints}}'') cfg.upstreams;
  cert = h: if h.tls.useACMEHost != null then let d = certs.${h.tls.useACMEHost}.directory; in { fullchainFile="${d}/fullchain.pem"; keyFile="${d}/key.pem"; } else h.tls.files;
  empty = v: if v == null then "" else v;
  hdrs = m: arr (k: "(${q k},${q m.${k}})") (builtins.attrNames m);
  route = h: p: pattern: r: ''Route{path:${q p},pattern:${bool pattern},exact:${bool (r.match=="exact")},upstream:${q (if r.proxyTo==null then "" else r.proxyTo)},status:${toString (if r.returnStatus==null then 0 else r.returnStatus)},strip:${bool r.stripPrefix},websocket:${bool r.websocket},policy:${q (if r.access==null then h.access else r.access)},rewrite:${q (empty r.rewritePath)},redirect:${q (if r.redirect==null then "" else r.redirect.target)},redirstatus:${toString (if r.redirect==null then 0 else r.redirect.status)},root:${q (if r.file==null then "" else r.file.root)},relative:${q (if r.file==null then "" else r.file.relative)},signed:${q (empty r.signedLink)},networks:${arr q r.clientNetworks},exclude:${arr q r.excludePrefix},req_headers:${hdrs r.requestHeaders},res_headers:${hdrs r.responseHeaders},cross:${bool r.rejectCrossSite},origin_policy:${q r.originPolicy},max_body:${toString r.maxBodyBytes},strict_cookies:${bool r.strictCookies},api:${bool (r.unauthenticated=="status401")}}'';
  hosts = named (n: h: let c=cert h; in ''Host{name:${q n},origin:${q h.publicOrigin},listeners:${arr q h.listeners},aliases:${arr q h.serverAliases},redirect_http:${bool h.forceSSL},certificate:${if c == null then "None" else ''Some(Certificate{chain:${q c.fullchainFile},key:${q c.keyFile},roots:${q h.tls.trustBundleFile}})''},routes:${("&[" + lib.concatStringsSep "," ((lib.mapAttrsToList (p: route h p false) h.locations) ++ (map (r: route h r.regex true r) h.patterns)) + "]")}}'') cfg.virtualHosts;
  providers = named (n: p: ''Provider{name:${q n},issuer:${q p.issuer},client:${q p.clientId},credential:${q ("oidc-"+n)},scopes:${arr q p.scopes},groups_claim:${q p.groupsClaim}}'') cfg.oidc.providers;
  policies = named (n: p: ''Policy{name:${q n},provider:${q p.provider},groups:${arr q p.requireAnyGroup},identity:${bool p.passIdentity},legacy:${bool p.legacyIdentityHeaders},check:${q (if p.forwardAuth==null then "" else p.forwardAuth.checkUrl)},socket:${q (if p.forwardAuth==null then "" else empty p.forwardAuth.unixSocket)},login:${q (if p.forwardAuth==null then "" else p.forwardAuth.loginPath)}}'') cfg.accessPolicies;
in pkgs.writeText "gate-site.rs" ''
  use crate::model::*;
  pub static SITE: Site = Site { listeners:${listeners}, hosts:${hosts}, pools:${pools}, providers:${providers}, policies:${policies} };
''
