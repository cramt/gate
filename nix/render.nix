{
  lib,
  pkgs,
  cfg,
  certs,
}:
let
  quote =
    s:
    if builtins.match ".*[[:cntrl:]].*" s != null then
      throw "gate: control character in string"
    else
      builtins.toJSON s;
  inherit (lib) boolToString;
  array = values: "&[" + lib.concatStringsSep ",\n" values + "]";
  strings = values: array (map quote values);
  optionalString = value: quote (if value == null then "" else value);
  table = render: attrs: array (lib.mapAttrsToList render attrs);
  struct =
    name: fields:
    name
    + " {\n"
    + lib.concatStringsSep ",\n" (lib.mapAttrsToList (key: value: "  ${key}: ${value}") fields)
    + "\n}";
  headers = attrs: array (lib.mapAttrsToList (name: value: "(${quote name}, ${quote value})") attrs);
  listener =
    name: l:
    struct "Listener" {
      name = quote name;
      https = boolToString (l.protocol == "https");
      http3 = boolToString l.http3;
      compression = toString l.compressionLevel;
      redirect_plain = boolToString l.redirectPlainHTTP;
      binds = strings (
        map (
          addr: (if lib.hasInfix ":" addr then "[${addr}]" else addr) + ":${toString l.port}"
        ) l.addresses
      );
    };
  endpoint =
    e:
    if e.unix != null then
      "Endpoint::Unix(${quote e.unix})"
    else
      "Endpoint::Tcp(${quote e.address}, ${toString e.port})";
  pool =
    name: u:
    struct "Pool" {
      name = quote name;
      sni = quote u.tls.serverName;
      ca = quote u.tls.caFile;
      authority = quote u.hostHeader;
      connect = toString u.connectTimeoutSeconds;
      idle = toString u.idleTimeoutSeconds;
      ws_idle = toString u.websocketIdleTimeoutSeconds;
      endpoints = array (map endpoint u.endpoints);
    };
  certificate =
    tls:
    let
      source =
        if tls.useACMEHost == null then
          tls.files
        else
          let
            dir = certs.${tls.useACMEHost}.directory;
          in
          {
            fullchainFile = "${dir}/fullchain.pem";
            keyFile = "${dir}/key.pem";
          };
      fields = {
        chain = quote source.fullchainFile;
        key = quote source.keyFile;
        roots = quote tls.trustBundleFile;
      };
    in
    if source == null then "None" else "Some(${struct "Certificate" fields})";
  route =
    host: path: pattern: r:
    struct "Route" {
      path = quote path;
      pattern = boolToString pattern;
      exact = boolToString (r.match == "exact");
      upstream = optionalString r.proxyTo;
      status = toString (if r.returnStatus == null then 0 else r.returnStatus);
      strip = boolToString r.stripPrefix;
      websocket = boolToString r.websocket;
      policy = quote (if r.access == null then host.access else r.access);
      rewrite = optionalString r.rewritePath;
      redirect = quote (if r.redirect == null then "" else r.redirect.target);
      redirstatus = toString (if r.redirect == null then 0 else r.redirect.status);
      root = quote (if r.file == null then "" else r.file.root);
      download_name = quote (if r.file == null then "" else r.file.downloadNameParameter);
      relative = quote (if r.file == null then "" else r.file.relative);
      signed = optionalString r.signedLink;
      nginx_key = boolToString (
        r.signedLink != null && cfg.signedLinks.${r.signedLink}.format == "nginx-set"
      );
      pass_authorization = boolToString r.passAuthorization;
      drop_headers = strings r.dropRequestHeaders;
      origin_up = optionalString r.upstreamOrigin;
      networks = strings r.clientNetworks;
      exclude = strings r.excludePrefix;
      req_headers = headers r.requestHeaders;
      res_headers = headers r.responseHeaders;
      cross = boolToString r.rejectCrossSite;
      origin_policy = quote r.originPolicy;
      max_body = toString r.maxBodyBytes;
      strict_cookies = boolToString r.strictCookies;
      api = boolToString (r.unauthenticated == "status401");
    };
  host =
    name: h:
    struct "Host" {
      name = quote name;
      origin = quote h.publicOrigin;
      listeners = strings h.listeners;
      aliases = strings h.serverAliases;
      redirect_http = boolToString h.forceSSL;
      redirect_unsafe = boolToString h.redirectUnsafeMethods;
      redirect_status = toString h.httpRedirectStatus;
      certificate = certificate h.tls;
      routes = array (
        lib.mapAttrsToList (p: route h p false) h.locations ++ map (r: route h r.regex true r) h.patterns
      );
    };
  provider =
    name: p:
    struct "Provider" {
      name = quote name;
      issuer = quote p.issuer;
      client = quote p.clientId;
      credential = quote ("oidc-" + name);
      scopes = strings p.scopes;
      groups_claim = quote p.groupsClaim;
      signing_algorithm = quote p.signingAlgorithm;
      callback_origin = quote (
        if p.sharedCallback == null then "" else cfg.virtualHosts.${p.sharedCallback.host}.publicOrigin
      );
      callback_path = quote (if p.sharedCallback == null then "" else p.sharedCallback.path);
    };
  policy =
    name: p:
    struct "Policy" {
      name = quote name;
      provider = quote p.provider;
      groups = strings p.requireAnyGroup;
      identity = boolToString p.passIdentity;
      legacy = boolToString p.legacyIdentityHeaders;
      user_from_subject = boolToString (p.legacyUserClaim == "sub");
      email_from_username = boolToString (p.legacyEmailClaim == "preferred_username");
      check = quote (if p.forwardAuth == null then "" else p.forwardAuth.checkUrl);
      socket = optionalString (if p.forwardAuth == null then null else p.forwardAuth.unixSocket);
      login = quote (if p.forwardAuth == null then "" else p.forwardAuth.loginPath);
    };
  site = struct "Site" {
    listeners = table listener cfg.listeners;
    hosts = table host cfg.virtualHosts;
    pools = table pool cfg.upstreams;
    providers = table provider cfg.oidc.providers;
    policies = table policy cfg.accessPolicies;
  };
in
pkgs.writeText "gate-site.rs" ''
  use crate::model::*;
  pub static SITE: Site = ${site};
''
