{ pkgs, module }:
pkgs.testers.runNixOSTest (
  { lib, ... }: {
    imports = [ (pkgs.path + "/nixos/tests/acme/dns01.nix") ];
    name = lib.mkForce "gate-dns01";
    meta.timeout = lib.mkForce 400;
    nodes.client = {
      imports = [ module ];
      networking.hosts."127.0.0.1" = [ "app.example.test" ];
      security.acme.certs."example.test" = {
        domain = lib.mkForce "example.test";
        extraDomainNames = [ "*.example.test" ];
        reloadServices = [ "gate.service" ];
        validMinDays = 3650;
      };
      services.gate = {
        enable = true;
        listeners.edge = {
          addresses = [ "127.0.0.1" ];
          port = 9443;
          protocol = "https";
          http3 = true;
        };
        virtualHosts."app.example.test" = {
          publicOrigin = "https://app.example.test:9443";
          listeners = [ "edge" ];
          access = "public";
          tls.useACMEHost = "example.test";
          tls.trustBundleFile = "/run/pebble-root.pem";
          locations."/".returnStatus = 204;
        };
      };
    };
    testScript = lib.mkForce ''
      import shlex
      start_all()
      acme.wait_for_open_port(15000)
      dnsserver.wait_for_open_port(8055)
      client.wait_for_unit("gate.service")
      root = acme.succeed("curl -ksSf https://localhost:15000/roots/0")
      assert "BEGIN CERTIFICATE" in root
      client.succeed("printf '%s' " + shlex.quote(root) + " > /run/pebble-root.pem")
      client.wait_until_succeeds("test -f /var/lib/acme/example.test/acme-success && systemctl reload gate", timeout=180)
      client.fail("ss -lntH 'sport = :80' | grep .")
      get = "${pkgs.curl}/bin/curl -fsS --cacert /run/pebble-root.pem --resolve app.example.test:9443:127.0.0.1 https://app.example.test:9443/ -o /dev/null -w '%{http_version}:%{http_code}' "
      for proto, result in [("--http1.1", "1.1:204"), ("--http2", "2:204"), ("--http3-only", "3:204")]:
          assert client.succeed(get + proto) == result
      serial = "openssl s_client -connect 127.0.0.1:9443 -servername app.example.test </dev/null 2>/dev/null | openssl x509 -noout -serial"
      client.succeed("systemd-run --unit=gate-hold ${pkgs.python3}/bin/python ${./hold.py}")
      client.wait_for_file("/run/held")
      first = client.succeed(serial)
      pid = client.succeed("systemctl show gate -p MainPID --value")
      client.succeed("systemctl start acme-order-renew-example.test.service")
      client.wait_until_succeeds("test \"$(" + serial + ")\" != " + shlex.quote(first.strip()), timeout=120)
      client.succeed("touch /run/rotated")
      client.wait_for_file("/run/survived")
      assert client.succeed("systemctl show gate -p MainPID --value") == pid
      assert client.succeed(get + "--http3-only") == "3:204"
      # A malformed replacement must retain the recently renewed chain in memory.
      current = client.succeed(serial)
      key = "/var/lib/acme/example.test/key.pem"
      client.succeed("cp -L " + key + " /run/previous.key && printf invalid >" + key)
      client.fail("systemctl reload gate")
      assert client.succeed(serial) == current
      assert client.succeed(get + "--http3-only") == "3:204"
      client.succeed("cat /run/previous.key >" + key + " && systemctl reload gate")
    '';
  }
)
