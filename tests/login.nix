{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-login";
  nodes.edge = { lib, ... }: {
    imports = [ module ];
    virtualisation.memorySize = 2400;
    environment.systemPackages = [
      pkgs.chromium
      pkgs.openssl
    ];
    networking.hosts."127.0.0.1" = [
      "app.test"
      "id.test"
      "central.test"
      "shared.test"
      "legacy.test"
      "alternate.test"
      "alias.test"
    ];
    systemd.services.fixture = {
      wantedBy = [ "multi-user.target" ];
      path = [ pkgs.openssl ];
      preStart = ''
        mkdir -p /run/fixture
        cd /run/fixture
        if [ ! -e server.pem ]; then
          openssl req -x509 -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -newkey rsa:2048 -nodes -subj /CN=Gate-Test-CA -days 2 -keyout ca.key -out ca.pem
          openssl req -new -newkey rsa:2048 -nodes -subj /CN=app.test -keyout server.key -out leaf.csr
          echo 'subjectAltName=DNS:app.test,DNS:id.test,DNS:legacy.test,DNS:central.test,DNS:shared.test,DNS:alternate.test,DNS:alias.test' >ext
          openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.pem
          openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=Unrelated-CA -days 2 -keyout other.key -out other.pem
          printf fixture-pass >client-secret
          printf 'set $secure_link_secret "fixture-signing-key";' >signed
          printf 'abcdefghij' >sample.txt
          chgrp gate server.key
          chmod 0640 server.key
        fi
      '';
      serviceConfig.ExecStart = "${
        pkgs.python3.withPackages (p: [ p.cryptography ])
      }/bin/python ${./issuer.py}";
    };
    systemd.services.shared-issuer = {
      after = [ "fixture.service" ];
      requires = [ "fixture.service" ];
      wantedBy = [ "multi-user.target" ];
      environment = {
        ISSUER = "https://id.test:9445/oauth2/openid/gate";
        CALLBACK_URI = "https://central.test:9443/oauth2/callback";
        SIGNING_ALGORITHM = "ES256";
        ISSUER_PORT = "9445";
      };
      serviceConfig.ExecStart = "${pkgs.python3.withPackages (p: [ p.cryptography ])}/bin/python ${./issuer.py}";
    };
    systemd.services.gate = {
      after = [ "fixture.service" ];
      requires = [ "fixture.service" ];
      environment.SSL_CERT_FILE = lib.mkForce "/run/fixture/ca.pem";
    };
    services.gate = {
      enable = true;
      listeners.edge = {
        addresses = [ "127.0.0.1" ];
        port = 9443;
        protocol = "https";
        http3 = true;
        redirectPlainHTTP = true;
      };
      listeners.tcp = {
        addresses = [ "127.0.0.1" ];
        port = 9446;
        protocol = "https";
      };
      virtualHosts."alternate.test" = {
        publicOrigin = "https://alternate.test:9446";
        listeners = [ "tcp" ];
        serverAliases = [ "alias.test" ];
        access = "public";
        tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
        tls.trustBundleFile = "/run/fixture/ca.pem";
        locations."/".returnStatus = 204;
      };
      oidc.providers.demo = {
        issuer = "https://id.test:9444";
        clientId = "gate";
        clientSecretFile = "/run/fixture/client-secret";
        groupsClaim = "groups";
      };
      oidc.providers.shared = {
        issuer = "https://id.test:9445/oauth2/openid/gate";
        clientId = "gate";
        clientSecretFile = "/run/fixture/client-secret";
        signingAlgorithm = "ES256";
        sharedCallback = { host = "central.test"; path = "/oauth2/callback"; };
      };
      accessPolicies.shared = {
        provider = "shared";
        legacyIdentityHeaders = true;
        legacyUserClaim = "sub";
        legacyEmailClaim = "preferred_username";
      };
      virtualHosts."central.test" = {
        access = "public";
        publicOrigin = "https://central.test:9443";
        listeners = [ "edge" ];
        tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
        locations."/".returnStatus = 404;
      };
      virtualHosts."shared.test" = {
        access = "shared";
        publicOrigin = "https://shared.test:9443";
        listeners = [ "edge" ];
        tls.files = { fullchainFile = "/run/fixture/server.pem"; keyFile = "/run/fixture/server.key"; };
        locations."/".proxyTo = "app";
      };
      accessPolicies.staff = {
        provider = "demo";
        requireAnyGroup = [ "operators" ];
        passIdentity = true;
      };
      accessPolicies.admin = {
        provider = "demo";
        requireAnyGroup = [ "admins" ];
      };
      signedLinks.files = {
        secretFile = "/run/fixture/signed";
        format = "nginx-set";
      };
      accessPolicies.legacy = {
        forwardAuth.checkUrl = "http://127.0.0.1:8100/oauth2/auth";
        legacyIdentityHeaders = true;
      };
      virtualHosts."legacy.test" = {
        serverAliases = [ "alias.test" ];
        publicOrigin = "https://legacy.test:9443";
        listeners = [ "edge" ];
        access = "legacy";
        locations."/".passAuthorization = true;
        tls.files = {
          fullchainFile = "/run/fixture/server.pem";
          keyFile = "/run/fixture/server.key";
        };
        tls.trustBundleFile = "/run/fixture/ca.pem";
        locations."/".proxyTo = "app";
      };
      upstreams = lib.genAttrs [ "trusted" "wrong-name" "wrong-ca" ] (name: {
        endpoints = [ { address = "127.0.0.1"; port = 9444; } ];
        protocol = "https";
        tls.serverName = if name == "wrong-name" then "unknown.test" else "id.test";
        tls.caFile = if name == "wrong-ca" then "/run/fixture/other.pem" else "/run/fixture/ca.pem";
      }) // {
        app.endpoints = [ { address = "127.0.0.1"; port = 8100; } ];
      };
      virtualHosts."app.test" = {
        listeners = [ "edge" "tcp" ];
        publicOrigin = "https://app.test:9443";
        access = "staff";
        tls.files = {
          fullchainFile = "/run/fixture/server.pem";
          keyFile = "/run/fixture/server.key";
        };
        tls.trustBundleFile = "/run/fixture/ca.pem";
        locations."/".proxyTo = "app";
        locations."/trusted/" = { access = "public"; proxyTo = "trusted"; stripPrefix = true; };
        locations."/wrong-name/" = { access = "public"; proxyTo = "wrong-name"; stripPrefix = true; };
        locations."/wrong-ca/" = { access = "public"; proxyTo = "wrong-ca"; stripPrefix = true; };
        locations."/admin" = {
          access = "admin";
          proxyTo = "app";
        };
        patterns = [
          {
            regex = "^/files/([a-z.]+)$";
            access = "public";
            signedLink = "files";
            file = {
              root = "/run/fixture";
              relative = "$1";
              downloadNameParameter = "filename";
            };
          }
        ];
        locations."/ws" = {
          access = "public";
          proxyTo = "app";
          websocket = true;
        };
        locations."/events" = {
          access = "public";
          proxyTo = "app";
        };
        locations."/echo" = {
          access = "public";
          proxyTo = "app";
          maxBodyBytes = 4096;
        };
        locations."/strip/" = {
          access = "public";
          proxyTo = "app";
          stripPrefix = true;
        };
        locations."/api" = {
          unauthenticated = "status401";
          proxyTo = "app";
        };
      };
    };
  };
  testScript = ''
    import re
    edge.start()
    edge.wait_for_unit("gate.service")
    edge.wait_for_open_port(9443)
    edge.wait_for_open_port(9444)
    c = "curl -sS --cacert /run/fixture/ca.pem -c /tmp/jar -b /tmp/jar "
    base = "https://app.test:9443"
    def status(path):
        return edge.succeed(c + " -o /dev/null -w '%{http_code}' " + base + path)
    assert status("/api") == "401"
    edge.wait_for_open_port(9445)
    edge.succeed("touch /run/fixture/hold-shared-discovery")
    edge.succeed("systemd-run --unit=held-login --remain-after-exit curl -fsS --cacert /run/fixture/ca.pem -o /dev/null https://shared.test:9443/_gate/oidc/start")
    edge.wait_for_file("/run/fixture/discovery-started")
    assert edge.succeed(c + " --max-time 5 -o /dev/null -w '%{http_code}' " + base + "/_gate/oidc/start") == "302"
    edge.succeed("touch /run/fixture/release-discovery")
    edge.wait_until_succeeds("test \"$(systemctl show held-login -p SubState --value)\" = exited")
    assert edge.succeed(c + " -L -H 'Accept: text/html' " + base + "/work?q=1") == "verified-operator"
    assert status("/admin") == "403"
    edge.wait_for_open_port(9445)
    # Step through the shared callback and verify the ticket's host, browser and single-use binding.
    import shlex
    def location(url):
        return edge.succeed(c + " -H 'Accept: text/html' -o /dev/null -w '%{redirect_url}' " + shlex.quote(url)).strip()
    shared = "https://shared.test:9443"
    original = shared + "/work?q=one%26two"
    authorize = location(original)
    central = location(authorize)
    assert central.startswith("https://central.test:9443/oauth2/callback?"), central
    ticket = location(central)
    assert ticket.startswith(shared + "/_gate/oidc/callback?ticket=") and "&" not in ticket, ticket
    def code(url, extra=""):
        return edge.succeed("curl -sS --cacert /run/fixture/ca.pem -o /dev/null -w '%{http_code}' " + extra + " " + shlex.quote(url))
    assert code(central) == "401"
    assert code(ticket, "-b __Host-gate-browser=other") == "401"
    assert location(ticket) == original
    assert code(ticket, "-b /tmp/jar") == "401"
    assert edge.succeed(c + shlex.quote(original)) == "verified-operator"
    import json
    identity = json.loads(edge.succeed(c + shared + "/inspect"))
    assert (identity["user"], identity["email"]) == ("verified-operator", "fixture-user")
    # Pin only the test leaf for the browser's local fixture PKI.
    pin = edge.succeed("openssl x509 -in /run/fixture/server.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64 -w0").strip()
    page = edge.succeed("chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --disable-background-networking --user-data-dir=/tmp/gate-browser --ignore-certificate-errors-spki-list=" + pin + " --dump-dom " + base + "/ 2>/tmp/browser.log", timeout=90)
    assert "verified-operator" in page, page
    shared_page = edge.succeed("chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --disable-background-networking --user-data-dir=/tmp/gate-browser --ignore-certificate-errors-spki-list=" + pin + " --dump-dom " + shared + "/ 2>/tmp/shared-browser.log", timeout=90)
    assert "verified-operator" in shared_page, shared_page
    edge.succeed("systemctl restart gate")
    edge.wait_for_open_port(9443)
    assert edge.succeed(c + base + "/api") == "verified-operator"
    page = edge.succeed(c + base + "/_gate/oidc/logout")
    match = re.search("value='([^']+)'", page)
    assert match is not None
    csrf = match.group(1)
    edge.succeed(c + " -X POST -H 'Origin: " + base + "' -d csrf=" + csrf + " " + base + "/_gate/oidc/logout")
    assert status("/api") == "401"
    edge.succeed("PATH=${pkgs.curl}/bin:$PATH ${pkgs.python3}/bin/python ${./traffic.py}")
  '';
}
