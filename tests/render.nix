{ pkgs, module }:
let
  inherit (pkgs) lib;
  rust = import ../nix/rust.nix { inherit lib; };
  asset = pkgs.writeTextDir "example.txt" "rendered file root";
  literal = ''München "report" #\share $1 {path}'' + builtins.fromJSON ''"\u2067RTL\u2069"'';
  host = {
    publicOrigin = "https://render.test:8443";
    listeners = [ "edge" ];
    access = "native";
    tls.files = {
      fullchainFile = "/run/example/chain";
      keyFile = "/run/example/key";
    };
    locations."/file".file = {
      root = toString asset;
      relative = literal;
    };
    locations."/proxy".proxyTo = ''pool "A"'';
    locations."/status" = {
      match = "exact";
      returnStatus = 204;
    };
    patterns = [
      {
        regex = ''^/a/(\d+)$'';
        redirect.target = "/one/$1";
      }
      {
        regex = "^/a/";
        redirect.target = "/two/{path}";
      }
    ];
  };
  evaluate =
    extra:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = pkgs.stdenv.hostPlatform.system;
      modules = [
        module
        {
          services.gate = {
            enable = true;
            listeners.edge = {
              protocol = "https";
              port = 8443;
              addresses = [ "127.0.0.1" ];
            };
            virtualHosts."render.test" = host;
            upstreams."pool \"A\"".endpoints = [ { unix = "/run/example/socket"; } ];
            oidc.providers.external = {
              issuer = "https://issuer.test";
              clientId = "gate";
              clientSecretFile = "/run/example/client-secret";
            };
            accessPolicies.native.provider = "external";
            accessPolicies.other.forwardAuth.checkUrl = "http://127.0.0.1:8080/check";
          };
        }
        extra
      ];
    };
  sourceFor = extra: (evaluate extra).config.system.build.gateSource;
  options = lib.optionAttrSetToDocList { services.gate = (evaluate { }).options.services.gate; };
  undocumented = map (o: o.name) (
    builtins.filter (o: (o.description or null) == null || o.description == "") options
  );
  invalid = [
    { services.gate.virtualHosts."render.test".locations."/proxy".access = "other"; }
    { services.gate.virtualHosts."render.test".locations."/empty".redirect.target = ""; }
    {
      services.gate.virtualHosts."render.test".locations."/empty".file = {
        root = "";
        relative = "a";
      };
    }
    { services.gate.accessPolicies.empty.forwardAuth.checkUrl = ""; }
  ];
  generated = sourceFor { };
  test = pkgs.writeText "render-test.rs" ''
    #[allow(dead_code)]
    #[path = "${../src/model.rs}"]
    mod model;
    #[path = "${generated}"]
    mod site;
    use model::{Action, AuthBackend, RouteMatch};
    fn main() {
        let site = &site::SITE;
        let routes = site.hosts[0].routes;
        let Action::File(ref file) = routes[0].action else { panic!("file action") };
        assert_eq!(file.relative.as_bytes(), include_bytes!("${pkgs.writeText "value" literal}"));
        assert_eq!(std::fs::read_to_string(std::path::Path::new(file.root).join("example.txt")).unwrap(), "rendered file root");
        assert!(matches!(routes[1].action, Action::Proxy { pool, .. } if pool == r#"pool "A""#));
        assert_eq!(routes[1].matcher, RouteMatch::Prefix);
        assert!(matches!(routes[2].action, Action::Return(204)));
        assert_eq!(routes[2].matcher, RouteMatch::Exact);
        assert_eq!(routes[3].matcher, RouteMatch::Regex);
        assert_eq!(routes[3].path, r"^/a/(\d+)$");
        assert!(matches!(routes[3].action, Action::Redirect { target: "/one/$1", .. }));
        assert!(matches!(routes[4].action, Action::Redirect { target: "/two/{path}", .. }));
        assert!(matches!(site.policies[0].backend, AuthBackend::Oidc("external")));
        assert!(matches!(site.policies[1].backend, AuthBackend::Forward { .. }));
    }
  '';
in
assert lib.assertMsg (
  undocumented == [ ]
) "Missing Gate option descriptions for ${lib.concatStringsSep ", " undocumented}";
assert builtins.all (extra: !(builtins.tryEval (sourceFor extra).drvPath).success) invalid;
assert !(builtins.tryEval (rust.string "line\nbreak")).success;
assert builtins.getContext (rust.string (toString asset)) == builtins.getContext (toString asset);
pkgs.runCommandCC "gate-render" { nativeBuildInputs = [ pkgs.rustc ]; } ''
  rustc --edition=2021 --crate-name render_test ${test} -o render-test
  ./render-test
  touch "$out"
''
