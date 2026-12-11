{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-service";
  nodes.edge = { ... }: {
    imports = [ module ];
    virtualisation.memorySize = 1024;
    services.gate = {
      enable = true;
      listeners.test = {
        addresses = [ "127.0.0.1" ];
        port = 8099;
        protocol = "http";
      };
      upstreams.app.endpoints = [
        {
          address = "localhost";
          port = 8100;
        }
      ];
      virtualHosts."edge.test" = {
        publicOrigin = "http://edge.test:8099";
        listeners = [ "test" ];
        access = "public";
        locations."/".proxyTo = "app";
        locations."/docs" = { returnStatus = 410; };
        locations."/docs/api" = { returnStatus = 400; };
        locations."/docs/api/" = { returnStatus = 409; };
        locations."/docs/pages/" = {
          returnStatus = 418;
          excludePrefix = [ "/docs/pages/raw" ];
        };
        locations."/docs/special/fixed" = { match = "exact"; returnStatus = 204; };
        locations."/docs/special/pass" = {
          match = "exact";
          returnStatus = 410;
          excludePrefix = [ "/docs/special/pass" ];
        };
        patterns = [
          { regex = "^/docs/special/([a-z]+)$"; redirect.target = "/first/$1"; }
          { regex = "^/docs/special/"; returnStatus = 409; }
        ];
        locations."/health" = {
          match = "exact";
          returnStatus = 204;
          clientNetworks = [ "127.0.0.0/8" ];
        };
        locations."/other-network" = {
          clientNetworks = [ "192.0.2.0/24" ];
          returnStatus = 204;
        };
      };
      virtualHosts."patterns.test" = {
        publicOrigin = "http://patterns.test:8099";
        listeners = [ "test" ];
        access = "public";
        patterns = [ { regex = "^/only$"; returnStatus = 204; } ];
      };
    };
    systemd.services.backend = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python -m http.server 8100 --bind 127.0.0.1 --directory ${pkgs.writeTextDir "index.html" "from backend"}";
    };
  };
  testScript = ''
    edge.start()
    edge.wait_for_unit("gate.service")
    edge.wait_for_open_port(8099)
    edge.wait_for_open_port(8100)
    base = "curl -sS --resolve edge.test:8099:127.0.0.1 http://edge.test:8099"
    assert edge.succeed(base + "/") == "from backend"
    assert edge.succeed(base + "/health -o /dev/null -w '%{http_code}'") == "204"
    assert edge.succeed("curl -s http://127.0.0.1:8099/ -o /dev/null -w '%{http_code}'") == "421"
    for path, expected in [
        ("/docs", "410"), ("/docs/pages/item", "418"), ("/docs/pages", "410"),
        ("/docs/pages/raw/item", "410"), ("/docs-extra", "404"),
        ("/docs/api", "400"), ("/docs/api/", "409"), ("/docs/api/item", "409"),
        ("/docs/apiary", "410"), ("/other-network", "403"),
        ("/docs/special/fixed", "204"), ("/docs/special/123", "409"),
    ]:
        assert edge.succeed(base + path + " -o /dev/null -w '%{http_code}'") == expected, path
    assert edge.succeed(base + "/docs/special/pass -o /dev/null -w '%{redirect_url}'") == "http://edge.test:8099/first/pass"
    patterns = "curl -sS -H 'Host: PATTERNS.test:8099' -o /dev/null -w '%{http_code}' http://127.0.0.1:8099"
    assert edge.succeed(patterns + "/only") == "204"
    assert edge.succeed(patterns + "/health") == "404"
    edge.succeed("systemctl reload gate")
  '';
}
