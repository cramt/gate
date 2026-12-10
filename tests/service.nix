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
        locations."/health" = {
          match = "exact";
          returnStatus = 204;
        };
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
    edge.succeed("systemctl reload gate")
  '';
}
