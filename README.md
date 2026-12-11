# Gate

Gate is a [Pingora](https://github.com/cloudflare/pingora) reverse proxy for NixOS
with native OpenID Connect (OIDC). It can take the place of the nginx or httpd
reverse proxy in a NixOS configuration. Declare your listeners, upstreams and
virtual hosts under `services.gate`. Existing nginx and httpd directives need
to be translated to Gate options.

Nix generates Rust routing tables, compiles a site-specific binary and runs it
as a systemd service. Routes and access policies ship in the binary. Certificates
and secrets stay in runtime files. Gate serves HTTP/1.1, HTTP/2 and optional HTTP/3.

## Example

This example publishes a dashboard at `https://app.example.net`. It redirects
HTTP to HTTPS, obtains a certificate using DNS-01 and signs users in through
an OIDC provider. The application listens on loopback and can trust the identity
headers that Gate supplies.

Add Gate to the inputs of your existing flake and import its NixOS module
alongside your host configuration.

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.gate = {
    url = "github:peigongdsd/gate";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, gate, ... }: {
    nixosConfigurations.web = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        gate.nixosModules.gate
        ./proxy.nix
      ];
    };
  };
}
```

Save the following module as `proxy.nix`. Replace the example domains, email,
issuer and client ID. Register `https://app.example.net/_gate/oidc/callback`
with the provider. The example assumes RS256 ID tokens and a `groups` claim
containing a list of names. Adapt the scopes and claims to your provider.

Provision the Cloudflare DNS token and OIDC client secret at the two paths
below before starting the services. Keep their contents out of the Nix store.

```nix
{ ... }:
{
  security.acme = {
    acceptTerms = true;
    defaults.email = "ops@example.net";
    certs."app.example.net" = {
      dnsProvider = "cloudflare";
      credentialFiles.CF_DNS_API_TOKEN_FILE = "/run/secrets/cloudflare-dns";
      reloadServices = [ "gate.service" ];
    };
  };

  services.gate = {
    enable = true;

    listeners = {
      http = {
        addresses = [ "0.0.0.0" "::" ];
        port = 80;
        protocol = "http";
        openFirewall = true;
      };
      https = {
        addresses = [ "0.0.0.0" "::" ];
        port = 443;
        protocol = "https";
        http3 = true;
        openFirewall = true;
      };
    };

    upstreams.dashboard.endpoints = [
      { address = "127.0.0.1"; port = 3000; }
    ];

    oidc.providers.company = {
      issuer = "https://id.example.net/realms/company";
      clientId = "dashboard";
      clientSecretFile = "/run/secrets/dashboard-oidc";
      scopes = [ "openid" "profile" "groups" ];
      groupsClaim = "groups";
    };

    accessPolicies = {
      login = {
        provider = "company";
        passIdentity = true;
      };
      operators = {
        provider = "company";
        requireAnyGroup = [ "operators" "admins" ];
        passIdentity = true;
      };
    };

    virtualHosts."app.example.net" = {
      publicOrigin = "https://app.example.net";
      listeners = [ "http" "https" ];
      forceSSL = true;
      tls.useACMEHost = "app.example.net";
      access = "login";

      locations = {
        "/" = {
          proxyTo = "dashboard";
          websocket = true;
        };
        "/api" = {
          proxyTo = "dashboard";
          unauthenticated = "status401";
        };
        "/admin" = {
          proxyTo = "dashboard";
          access = "operators";
        };
        "/healthz" = {
          match = "exact";
          access = "public";
          returnStatus = 204;
        };
      };
    };
  };
}
```

| Request | What Gate does |
| --- | --- |
| `/` | Redirects a signed-out browser to login. After login, sends `X-Gate-Issuer` and `X-Gate-Subject` to the dashboard. |
| `/api/events` | Inherits the login policy and returns 401 to unauthenticated clients. |
| `/admin/users` | Requires membership in either `operators` or `admins`. Other signed-in users receive 403. |
| `/healthz` | Returns 204 locally. This checks Gate alone. The public exception applies only to that exact path. |

Build and inspect the compiled routes before switching the host.

```sh
nix build .#nixosConfigurations.web.config.system.build.gate
./result/bin/gate describe
```

The generated Rust is available as `config.system.build.gateSource`.
See the [module options](nix/module.nix), [operations guide](docs/operations.md)
and [design notes](DESIGN.md) for shared OIDC callbacks, certificate rotation,
routing rules and tests.

## License

Gate is licensed under the [GNU General Public License, version 3 only](LICENSE)
(`GPL-3.0-only`). Dependencies retain their own licenses.
