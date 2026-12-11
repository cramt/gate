{ pkgs, module }:
let
  domain = "gate.tailnet-test.ts.net";
  # Signs a fresh leaf for the fake tailscaled to hand out, creating the CA on first use.
  issue = pkgs.writeShellScript "issue-tailnet-cert" ''
    set -eu
    export PATH=${pkgs.openssl}/bin:$PATH
    cd /run/fake-tailnet
    if [ ! -f ca.pem ]; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
        -subj /CN=tailnet-test -keyout ca.key -out ca.pem
    fi
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=${domain} \
      -keyout ${domain}.key -out leaf.csr
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial "0x$(openssl rand -hex 16)" \
      -days 30 -extfile <(printf 'subjectAltName=DNS:${domain}\nextendedKeyUsage=serverAuth\n') \
      -out ${domain}.crt
  '';
in
pkgs.testers.runNixOSTest (
  { lib, ... }: {
    name = "gate-tailscale";
    nodes.machine = {
      imports = [ module ];
      networking.hosts."127.0.0.1" = [ domain ];
      services.tailscale.enable = true;
      systemd.services.tailscaled.serviceConfig = {
        Type = lib.mkForce "simple";
        ExecStartPre = [ "${pkgs.coreutils}/bin/mkdir -p /run/fake-tailnet" "${issue}" ];
        ExecStart = lib.mkForce [ "" "${pkgs.python3}/bin/python ${./tailscaled.py}" ];
        ExecStopPost = lib.mkForce [ "" ];
      };
      services.gate = {
        enable = true;
        listeners.tailnet = {
          addresses = [ "127.0.0.1" ];
          port = 8443;
          protocol = "https";
          http3 = true;
        };
        virtualHosts.${domain} = {
          publicOrigin = "https://${domain}:8443";
          listeners = [ "tailnet" ];
          access = "public";
          tls.tailscale = true;
          tls.trustBundleFile = "/run/fake-tailnet/ca.pem";
          locations."/".returnStatus = 204;
        };
      };
    };
    testScript = ''
      start_all()
      machine.wait_for_unit("gate.service")
      get = "${pkgs.curl}/bin/curl -fsS --cacert /run/fake-tailnet/ca.pem https://${domain}:8443/ -o /dev/null -w '%{http_version}:%{http_code}' "
      machine.wait_until_succeeds(get + "--http1.1", timeout=90)
      for proto, result in [("--http1.1", "1.1:204"), ("--http2", "2:204"), ("--http3-only", "3:204")]:
          assert machine.succeed(get + proto) == result

      # tailscaled must have served the pair to the Gate user through permitCertUid.
      uid = machine.succeed("id -u gate").strip()
      assert uid in machine.succeed("cat /run/fake-tailnet/peers").split()
      assert machine.succeed("stat -c %U:%a /var/lib/gate-tailscale/${domain}/key.pem").strip() == "gate:600"

      serial = "${pkgs.openssl}/bin/openssl s_client -connect 127.0.0.1:8443 -servername ${domain} </dev/null 2>/dev/null | ${pkgs.openssl}/bin/openssl x509 -noout -serial"
      first = machine.succeed(serial)
      pid = machine.succeed("systemctl show gate -p MainPID --value")
      machine.succeed("${issue}")
      machine.succeed("systemctl start gate-tailscale-certs.service")
      assert machine.succeed(serial) != first
      assert machine.succeed("systemctl show gate -p MainPID --value") == pid
      assert machine.succeed(get + "--http3-only") == "3:204"
      machine.succeed("systemctl list-timers gate-tailscale-certs.timer | grep -q gate-tailscale-certs")
    '';
  }
)
