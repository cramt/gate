{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-login";
  nodes.edge = { lib, ... }: {
    imports = [ module ];
    virtualisation.memorySize = 1600;
    networking.hosts."127.0.0.1" = ["app.test" "id.test"];
    systemd.services.fixture = {
      wantedBy = ["multi-user.target"];
      path = [pkgs.openssl];
      preStart = ''
        mkdir -p /run/fixture
        cd /run/fixture
        if [ ! -e server.pem ]; then
          openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=Gate-Test-CA -days 2 -keyout ca.key -out ca.pem
          openssl req -new -newkey rsa:2048 -nodes -subj /CN=app.test -keyout server.key -out leaf.csr
          echo 'subjectAltName=DNS:app.test,DNS:id.test' >ext
          openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.pem
          printf fixture-pass >client-secret
          chgrp gate server.key
          chmod 0640 server.key
        fi
      '';
      serviceConfig.ExecStart = "${pkgs.python3.withPackages (p:[p.cryptography])}/bin/python ${./issuer.py}";
    };
    systemd.services.gate = {
      after = ["fixture.service"]; requires = ["fixture.service"];
      environment.SSL_CERT_FILE = lib.mkForce "/run/fixture/ca.pem";
    };
    services.gate = {
      enable = true;
      listeners.edge = { addresses=["127.0.0.1"]; port=9443; protocol="https"; };
      oidc.providers.demo = { issuer="https://id.test:9444"; clientId="gate"; clientSecretFile="/run/fixture/client-secret"; groupsClaim="groups"; };
      accessPolicies.staff = { provider="demo"; requireAnyGroup=["operators"]; passIdentity=true; };
      accessPolicies.admin = { provider="demo"; requireAnyGroup=["admins"]; };
      upstreams.app.endpoints = [{address="127.0.0.1";port=8100;}];
      virtualHosts."app.test" = {
        listeners=["edge"]; publicOrigin="https://app.test:9443"; access="staff";
        tls.files={fullchainFile="/run/fixture/server.pem"; keyFile="/run/fixture/server.key";};
        tls.trustBundleFile="/run/fixture/ca.pem";
        locations."/".proxyTo="app"; locations."/admin"={access="admin";proxyTo="app";};
        locations."/api"={unauthenticated="status401";proxyTo="app";};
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
    assert edge.succeed(c + " -L -H 'Accept: text/html' " + base + "/work?q=1") == "verified-operator"
    assert status("/admin") == "403"
    edge.succeed("systemctl restart gate")
    edge.wait_for_open_port(9443)
    assert edge.succeed(c + base + "/api") == "verified-operator"
    page = edge.succeed(c + base + "/_gate/oidc/logout")
    csrf = re.search("value='([^']+)'",page).group(1)
    edge.succeed(c + " -X POST -H 'Origin: " + base + "' -d csrf=" + csrf + " " + base + "/_gate/oidc/logout")
    assert status("/api") == "401"
  '';
}
