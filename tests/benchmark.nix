{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "gate-benchmark";
  nodes.edge = {
    imports = [ (import ./login-node.nix { inherit pkgs module; }) ];
    virtualisation.cores = 4;
    environment.systemPackages = [ pkgs.nghttp2 ];
    systemd.services.gate.environment.RUST_LOG = "warn";
  };
  testScript = ''
    import os
    from datetime import timedelta
    from pathlib import Path

    edge.start()
    edge.wait_for_unit("gate.service")
    for port in (8100, 9443, 9444, 9446):
        edge.wait_for_open_port(port)
    # The test driver defaults to a slow emulated clock on x86.
    clocks = "/sys/devices/system/clocksource/clocksource0"
    if "kvm-clock" in edge.succeed(f"cat {clocks}/available_clocksource").split():
        edge.succeed(f"echo kvm-clock > {clocks}/current_clocksource")
    report = edge.succeed("${pkgs.python3}/bin/python ${./benchmark.py}", timeout=timedelta(minutes=3))
    (Path(os.environ["out"]) / "benchmark.json").write_text(report)
  '';
}
