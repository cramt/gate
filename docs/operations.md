# Operating Gate

Start with the [complete NixOS example](../README.md#example). The snippets below extend an existing HTTPS host.

## Browser access

```nix
{
  services.gate.oidc.providers.company = {
    issuer = "https://id.example.net/realms/company";
    clientId = "app"; clientSecretFile = "/run/secrets/gate-oidc";
    scopes = ["openid" "groups"]; groupsClaim = "groups";
  };
  services.gate.accessPolicies.staff = {
    provider = "company"; requireAnyGroup = ["operators"]; passIdentity = true;
  };
  services.gate.virtualHosts."app.example.net".access = "staff";
}
```

Register the exact callback `https://app.example.net/_gate/oidc/callback`. Native login uses authorization code with S256 PKCE, state, nonce, ID tokens verified with the configured signing algorithm and opaque host-only cookies. Gate keeps sessions in `/var/lib/gate/sessions.redb` across process restarts. The first switch from a SQLite-based generation starts a fresh session store, so each protected host signs in through the existing provider again. Previous generations still use their original SQLite file on rollback. Gate forwards the verified issuer and subject as `X-Gate-Issuer` and `X-Gate-Subject` when enabled. Protect backend listeners from direct untrusted access. An API route can set `unauthenticated = "status401"`. Logout uses a confirmation form and same-origin POST.

To share one registered callback between applications, point the provider at an existing HTTPS virtual host and give it a unique callback path.

```nix
services.gate.oidc.providers.company = {
  issuer = "https://id.example.net/oauth2/openid/company";
  clientId = "company";
  clientSecretFile = "/run/secrets/company-oidc";
  signingAlgorithm = "ES256"; # The default is RS256.
  sharedCallback = { host = "login.example.net"; path = "/oauth2/callback"; };
};
```

For a native policy with `legacyIdentityHeaders = true`, the default user header carries the preferred username (falling back to the subject), and the email header carries only a verified email. Choose `legacyUserClaim = "sub"` to send the stable subject. For a backend that historically expects a signed account name in its email header, set `legacyEmailClaim = "preferred_username"`. This field then denotes an account name.

Register `https://login.example.net/oauth2/callback` with the provider. The callback host can return 404 for its other paths. Gate returns a single-use ticket to the initiating application's canonical origin. That origin checks its browser cookie before Gate exchanges the authorization code and creates the local session. An existing provider SSO session can carry a user through subsequent application logins.

To retain an existing OAuth2 Proxy deployment, define a policy with `forwardAuth.checkUrl` pointing at its internal auth endpoint and `forwardAuth.loginPath` pointing at the local sign-in route. An optional `forwardAuth.unixSocket` selects a Unix transport. A 2xx check admits the request. A 401 starts login on eligible routes and a 403 denies access. `legacyIdentityHeaders` enables the user/email headers for applications that consume them. A protected route can set `passAuthorization = true` when an authenticated application also expects its own authorization header. The auth check itself receives the session cookies. Grant socket access via `services.gate.supplementaryGroups`.

## Tailscale certificates

A host on a tailnet can serve the certificate that tailscaled issues for its MagicDNS name. Enable HTTPS certificates for the tailnet in the Tailscale admin console, then select `tls.tailscale` in place of `tls.useACMEHost`.

```nix
{
  services.tailscale.enable = true;
  services.gate.virtualHosts."web.tailnet-name.ts.net" = {
    publicOrigin = "https://web.tailnet-name.ts.net";
    listeners = [ "https" ];
    access = "public";
    tls.tailscale = true;
    locations."/".proxyTo = "dashboard";
  };
}
```

The module sets `services.tailscale.permitCertUid = "gate"` and adds `gate-tailscale-certs.service`. The service runs `tailscale cert` as the Gate user at boot and daily from a timer, writes the pair below `/var/lib/gate-tailscale/<host>/` and reloads Gate. tailscaled renews the certificate itself, and Gate keeps the previous verified pair if a reload rejects the new one. The service retries every 30 seconds until tailscaled can issue the certificate, so HTTPS on this host becomes available after tailscaled connects. The hostname must end in `.ts.net` and cannot have aliases, because tailscaled issues certificates only for the node's own name. A host uses one certificate source, so evaluation fails if it also sets `tls.useACMEHost` or `tls.files`.

## Routing and qualification

Literal exact routes take precedence, followed by the ordered `virtualHosts.<host>.patterns` regex list and then the longest segment-prefix. Regex routes support capture expansion in rewrites, redirects and file paths. File serving uses Linux directory-relative opens and supports byte ranges. Input identity headers and Gate cookies are stripped before application forwarding.

The [design specification](../DESIGN.md) covers compilation, routing, authentication and certificate rotation. The module definitions are in [nix/module.nix](../nix/module.nix). The test configurations are runnable fixtures for plain HTTP, TLS, QUIC, DNS issuance and OIDC. Run `nix flake check -L` on Linux with KVM. A production migration requires testing the actual application's routes, upstream permissions, authentication integration and cutover plan.

## Operational settings

| Setting | Behavior |
| --- | --- |
| `listeners.<name>.http3` | Binds UDP on the TLS port. TCP clients receive an Alt-Svc advertisement. |
| `listeners.<name>.redirectPlainHTTP` | Redirects a cleartext request on the TLS port to the declared canonical origin with status 307. |
| `listeners.<name>.compressionLevel` | Enables upstream response compression when positive. Zero disables it. |
| `upstreams.<name>.endpoints` | Accepts TCP addresses or Unix sockets. Multiple endpoints rotate in declaration order. HTTPS pools require a verification name and can supply a private CA. |
| `locations.<path>.websocket` | Allows HTTP/1.1 WebSocket upgrades. Ordinary response bodies, including server-sent events, stream through the proxy. |
| `locations.<path>.signedLink` | Validates an expiring nginx-compatible download signature. File routes can use `file.downloadNameParameter` for an attachment filename. |
| `locations.<path>.clientNetworks` | Restricts access by the connecting peer's IP. A client-supplied forwarding header cannot grant access. |

Publish a new system generation for routing or authorization changes. Use a certificate reload for renewal. On first boot a TLS host becomes available once its certificate validates. A failed renewal retains the last verified pair until expiry. HTTP is available independently of certificate issuance. A service restart interrupts connections and persistent native sessions remain available for subsequent requests.

The renderer test compiles a synthetic site and checks the values Rust receives. The service test exercises route precedence and the compiled module with a real upstream. The login test runs a local OpenID Provider and Chromium, then exercises restart, policy enforcement, OAuth2 Proxy compatibility, signed ranges, WebSocket, streaming and HTTP/3 uploads. The DNS test uses the Pebble ACME CA, a DNS challenge server and the NixOS ACME unit to renew a wildcard certificate while a TCP client keeps its connection. The Tailscale test replaces tailscaled with a local stand-in for its certificate endpoint, then checks the Gate user's fetch, HTTPS over each protocol and rotation without a restart.
