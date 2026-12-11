{
  config,
  lib,
  pkgs,
  gateCrane,
  ...
}:
let
  inherit (lib) mkOption types mkIf;
  cfg = config.services.gate;
  opt = type: default: mkOption { inherit type default; };
  req = type: mkOption { inherit type; };
  sub = options: types.submodule { inherit options; };
  collection = opts: opt (types.attrsOf (sub opts)) { };
  list = opt (types.listOf types.str) [ ];
  flag = opt types.bool false;
  text = opt types.str "";
  optionalText = opt (types.nullOr types.str) null;
  privatePath = types.addCheck types.str (
    s:
    lib.hasPrefix "/" s
    && !(lib.hasPrefix "/nix/store/" s)
    && !(builtins.hasContext s)
    && builtins.match "[^[:cntrl:]]+" s != null
  );
  ident = s: builtins.match "[a-zA-Z0-9_-]+" s != null;
  hostName = s: builtins.match "[a-z0-9]([a-z0-9.-]*[a-z0-9])?" s != null;
  routeOpts = {
    match = opt (types.enum [
      "prefix"
      "exact"
    ]) "prefix";
    access = optionalText;
    proxyTo = optionalText;
    returnStatus = opt (types.nullOr (
      types.addCheck types.int (s: s == 204 || (s >= 400 && s <= 599))
    )) null;
    unauthenticated = opt (types.enum [
      "redirect"
      "status401"
    ]) "redirect";
    websocket = flag;
    stripPrefix = flag;
    rewritePath = optionalText;
    redirect = opt (types.nullOr (sub {
      status = opt (types.enum [
        301
        302
        303
        307
        308
      ]) 302;
      target = req types.nonEmptyStr;
    })) null;
    file = opt (types.nullOr (sub {
      root = req types.nonEmptyStr;
      relative = req types.str;
      downloadNameParameter = text;
    })) null;
    signedLink = optionalText;
    clientNetworks = list;
    excludePrefix = list;
    requestHeaders = opt (types.attrsOf types.str) { };
    responseHeaders = opt (types.attrsOf types.str) { };
    rejectCrossSite = flag;
    originPolicy = opt (types.enum [
      "default"
      "same-origin"
      "same-origin-or-absent"
    ]) "default";
    maxBodyBytes = opt types.ints.unsigned 0;
    strictCookies = flag;
    passAuthorization = flag;
    dropRequestHeaders = list;
    upstreamOrigin = optionalText;
  };
  hosts = builtins.attrValues cfg.virtualHosts;
  acme = config.security.acme.certs;
  used = h: r: if r.access == null then h.access else r.access;
  rule = assertion: message: {
    inherit assertion;
    message = "services.gate." + message;
  };
  mapRules = attrs: f: lib.concatLists (lib.mapAttrsToList f attrs);
  endpoints = lib.concatLists (
    lib.mapAttrsToList (
      n: l:
      map (addr: {
        inherit addr;
        inherit (l) port;
      }) l.addresses
    ) cfg.listeners
  );
  conflicts =
    a: b:
    a.port == b.port
    && (
      a.addr == b.addr
      || (
        lib.hasInfix ":" a.addr == lib.hasInfix ":" b.addr
        && (
          builtins.elem a.addr [
            "::"
            "0.0.0.0"
          ]
          || builtins.elem b.addr [
            "::"
            "0.0.0.0"
          ]
        )
      )
    );
  allowedPolicy = p: p == "public" || builtins.hasAttr p cfg.accessPolicies;
  checks = [
    (rule (
      cfg.listeners != { } && cfg.virtualHosts != { }
    ) "enable requires listeners and virtualHosts")
    (rule (builtins.all (
      a: builtins.length (builtins.filter (conflicts a) endpoints) == 1
    ) endpoints) "listeners overlap")
  ]
  ++ mapRules cfg.listeners (
    n: l:
    let
      names = lib.concatLists (
        lib.mapAttrsToList (
          k: h: lib.optionals (builtins.elem n h.listeners) ([ k ] ++ h.serverAliases)
        ) cfg.virtualHosts
      );
    in
    [
      (rule (
        !(l.http3 || l.redirectPlainHTTP) || l.protocol == "https"
      ) "listeners.${n}.http3 requires TLS")
      (rule (l.addresses != [ ] && names != [ ]) "listeners.${n} needs an address and host")
      (rule (names == lib.unique names) "listeners.${n} has duplicate hostnames")
    ]
  )
  ++ mapRules cfg.virtualHosts (
    n: h:
    let
      tls = builtins.any (l: (cfg.listeners.${l}.protocol or "") == "https") h.listeners;
      http = builtins.any (l: (cfg.listeners.${l}.protocol or "") == "http") h.listeners;
      sources = builtins.filter (x: x != null) [
        h.tls.files
        h.tls.useACMEHost
      ];
      ps = map (r: used h r) ((builtins.attrValues h.locations) ++ h.patterns);
      providers = lib.unique (
        map (
          p:
          let
            a = cfg.accessPolicies.${p} or { };
          in
          if (a.forwardAuth or null) != null then { forward = true; } else { oidc = a.provider or ""; }
        ) (builtins.filter (p: p != "public") ps)
      );
    in
    [
      (rule (
        builtins.all hostName ([ n ] ++ h.serverAliases)
        && builtins.match ("(http|https)://" + lib.escapeRegex n + "(:[0-9]+)?") h.publicOrigin != null
      ) "virtualHosts.${n}.publicOrigin or hostname invalid")
      (rule (
        h.listeners != [ ] && builtins.all (l: builtins.hasAttr l cfg.listeners) h.listeners
      ) "virtualHosts.${n}.listeners invalid")
      (rule (
        builtins.length sources == (if tls then 1 else 0)
      ) "virtualHosts.${n}.tls needs one source for HTTPS")
      (rule (
        h.tls.useACMEHost == null || builtins.hasAttr h.tls.useACMEHost acme
      ) "virtualHosts.${n}.tls.useACMEHost references unknown certificate")
      (rule (
        allowedPolicy h.access && builtins.length providers <= 1
      ) "virtualHosts.${n}.access invalid or mixes providers")
      (rule (
        (lib.hasPrefix "https://" h.publicOrigin == tls)
        && (!http || !tls || h.forceSSL)
        && (providers == [ ] || tls)
      ) "virtualHosts.${n} scheme and listener mismatch")
    ]
    ++ lib.concatMap (r: [
      (rule (
        (builtins.length (
          lib.filter (v: v != null) [
            r.proxyTo
            r.returnStatus
            r.redirect
            r.file
          ]
        )) == 1
        && (r.proxyTo == null || builtins.hasAttr r.proxyTo cfg.upstreams)
      ) "virtualHosts.${n} route needs one valid action")
      (rule (builtins.all (
        k:
        builtins.match "[a-zA-Z0-9-]+" k != null
        && !(builtins.elem (lib.toLower k) [
          "host"
          "content-length"
          "transfer-encoding"
          "connection"
          "upgrade"
          "trailer"
        ])
      ) r.dropRequestHeaders) "virtualHosts.${n} invalid request header removal")
      (rule (
        allowedPolicy (used h r) && (r.signedLink == null || builtins.hasAttr r.signedLink cfg.signedLinks)
      ) "virtualHosts.${n} unknown access policy or signed-link secret")
    ]) ((builtins.attrValues h.locations) ++ h.patterns)
    ++ mapRules h.locations (
      p: r: [
        (rule (
          lib.hasPrefix "/" p
          && !(lib.hasPrefix "//" p)
          && !(lib.hasInfix "?" p)
          && !(lib.hasInfix "%" p)
          && !(lib.hasInfix "//" p)
          && !(lib.hasInfix "\\" p)
          && !(builtins.any (
            s:
            builtins.elem s [
              "."
              ".."
              "_gate"
            ]
          ) (lib.splitString "/" p))
        ) "virtualHosts.${n}.locations.${p} invalid path")
        (rule (allowedPolicy (used h r)) "virtualHosts.${n}.locations.${p}.access unknown")
      ]
    )
  )
  ++ mapRules cfg.upstreams (
    n: u: [
      (rule (
        u.endpoints != [ ]
        && builtins.all (
          e:
          if e.unix != null then
            lib.hasPrefix "/" e.unix && e.address == null && e.port == null && u.protocol == "http"
          else
            e.address != null && e.port != null
        ) u.endpoints
      ) "upstreams.${n}.endpoints invalid")
      (rule (
        (u.protocol == "https") == (u.tls.serverName != "")
      ) "upstreams.${n}.tls.serverName required precisely for HTTPS")
    ]
  )
  ++ mapRules cfg.signedLinks (n: _: [ (rule (ident n) "signedLinks.${n} invalid name") ])
  ++ mapRules cfg.oidc.providers (
    n: p: [
      (rule (
        ident n && lib.hasPrefix "https://" p.issuer && builtins.elem "openid" p.scopes
      ) "oidc.providers.${n} requires HTTPS issuer and openid scope")
      (rule (
        p.sharedCallback == null
        || (
          lib.hasPrefix "https://" (cfg.virtualHosts.${p.sharedCallback.host}.publicOrigin or "")
          && builtins.match "(/[a-zA-Z0-9_-]+)+" p.sharedCallback.path != null
          && !(lib.hasPrefix "/_gate/" (p.sharedCallback.path + "/"))
          && builtins.all (
            other: other == n || cfg.oidc.providers.${other}.sharedCallback != p.sharedCallback
          ) (builtins.attrNames cfg.oidc.providers)
        )
      ) "oidc.providers.${n}.sharedCallback requires a unique path on a configured HTTPS virtual host")
    ]
  )
  ++ mapRules cfg.accessPolicies (
    n: p: [
      (rule (
        n != "public"
        && (
          (p.legacyUserClaim == "preferred_username" && p.legacyEmailClaim == "email")
          || (p.legacyIdentityHeaders && p.forwardAuth == null)
        )
        && (
          if p.forwardAuth != null then
            p.provider == ""
            && p.requireAnyGroup == [ ]
            && lib.hasPrefix "/" p.forwardAuth.loginPath
            && !lib.hasPrefix "//" p.forwardAuth.loginPath
          else
            builtins.hasAttr p.provider cfg.oidc.providers
            && (p.requireAnyGroup == [ ] || (cfg.oidc.providers.${p.provider}.groupsClaim or "") != "")
        )
      ) "accessPolicies.${n} invalid provider or groups claim")
    ]
  );
  failures = map (r: r.message) (lib.filter (r: !r.assertion) checks);
  site =
    if failures != [ ] then
      throw (lib.concatStringsSep "\n" failures)
    else
      import ./render.nix {
        inherit lib pkgs cfg;
        certs = acme;
      };
  package = pkgs.callPackage ./package.nix { inherit site gateCrane; };
  lowPorts = builtins.any (e: e.port < 1024) endpoints;
  groups = lib.unique (
    cfg.supplementaryGroups
    ++ lib.filter (g: g != null) (
      map (
        h:
        if h.tls.useACMEHost != null then
          (acme.${h.tls.useACMEHost}.group or null)
        else if h.tls.files != null then
          h.tls.files.readGroup
        else
          null
      ) hosts
    )
  );
in
{
  options.services.gate = {
    enable = lib.mkEnableOption "Gate compiled reverse proxy";
    supplementaryGroups = list;
    signedLinks = collection {
      secretFile = req privatePath;
      format = opt (types.enum [
        "raw"
        "nginx-set"
      ]) "raw";
    };
    listeners = collection {
      addresses = req (types.listOf types.str);
      port = req types.port;
      protocol = req (
        types.enum [
          "http"
          "https"
        ]
      );
      openFirewall = flag;
      http3 = flag;
      redirectPlainHTTP = flag;
      compressionLevel = opt (types.ints.between 0 9) 0;
    };
    upstreams = collection {
      endpoints = req (
        types.listOf (sub {
          address = optionalText;
          port = opt (types.nullOr types.port) null;
          unix = optionalText;
        })
      );
      protocol = opt (types.enum [
        "http"
        "https"
      ]) "http";
      tls.serverName = text;
      tls.caFile = text;
      hostHeader = text;
      connectTimeoutSeconds = opt types.ints.positive 5;
      idleTimeoutSeconds = opt types.ints.positive 60;
      websocketIdleTimeoutSeconds = opt types.ints.positive 3600;
    };
    virtualHosts = collection {
      listeners = req (types.listOf types.str);
      publicOrigin = req types.str;
      access = req types.str;
      serverAliases = list;
      forceSSL = flag;
      redirectUnsafeMethods = flag;
      httpRedirectStatus = opt (types.enum [
        301
        302
        307
        308
      ]) 308;
      tls.useACMEHost = optionalText;
      tls.files = opt (types.nullOr (sub {
        fullchainFile = req types.str;
        keyFile = req privatePath;
        readGroup = optionalText;
      })) null;
      tls.trustBundleFile = text;
      locations = collection routeOpts;
      patterns = opt (types.listOf (sub (routeOpts // { regex = req types.str; }))) [ ];
    };
    oidc.providers = collection {
      issuer = req types.str;
      clientId = req types.str;
      clientSecretFile = req privatePath;
      scopes = opt (types.listOf types.str) [ "openid" ];
      groupsClaim = text;
      signingAlgorithm = opt (types.enum [
        "RS256"
        "ES256"
      ]) "RS256";
      sharedCallback = opt (types.nullOr (sub {
        host = req types.str;
        path = req types.str;
      })) null;
    };
    accessPolicies = collection {
      provider = text;
      forwardAuth = opt (types.nullOr (sub {
        checkUrl = req types.nonEmptyStr;
        unixSocket = optionalText;
        loginPath = opt types.str "/oauth2/start";
      })) null;
      requireAnyGroup = list;
      passIdentity = flag;
      legacyIdentityHeaders = flag;
      legacyUserClaim = opt (types.enum [
        "sub"
        "preferred_username"
      ]) "preferred_username";
      legacyEmailClaim = opt (types.enum [
        "email"
        "preferred_username"
      ]) "email";
    };
  };
  config = mkIf cfg.enable {
    assertions = checks;
    system.build.gate = package;
    system.build.gateSource = site;
    users.users.gate = {
      isSystemUser = true;
      group = "gate";
    };
    users.groups.gate = { };
    networking.firewall.allowedUDPPorts = lib.mapAttrsToList (_: l: l.port) (
      lib.filterAttrs (_: l: l.openFirewall && l.http3) cfg.listeners
    );
    networking.firewall.allowedTCPPorts = lib.mapAttrsToList (_: l: l.port) (
      lib.filterAttrs (_: l: l.openFirewall) cfg.listeners
    );
    systemd.services.gate = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment.SSL_CERT_FILE = config.security.pki.caBundle;
      serviceConfig = {
        Type = "notify";
        TimeoutStartSec = 35;
        User = "gate";
        Group = "gate";
        SupplementaryGroups = groups;
        ExecStart = "${package}/bin/gate serve";
        ExecReload = "${package}/bin/gate reload-certificates";
        Restart = "on-failure";
        RestartSec = 3;
        TimeoutStopSec = 45;
        RuntimeDirectory = "gate";
        RuntimeDirectoryMode = "0700";
        UMask = "0077";
        StateDirectory = lib.optional (cfg.accessPolicies != { }) "gate";
        StateDirectoryMode = "0700";
        LoadCredential =
          lib.mapAttrsToList (n: p: "oidc-${n}:${p.clientSecretFile}") cfg.oidc.providers
          ++ lib.mapAttrsToList (n: v: "signed-${n}:${v.secretFile}") cfg.signedLinks;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        CapabilityBoundingSet = lib.optional lowPorts "CAP_NET_BIND_SERVICE";
        AmbientCapabilities = lib.optional lowPorts "CAP_NET_BIND_SERVICE";
      };
    };
  };
}
