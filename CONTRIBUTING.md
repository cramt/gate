# Testing Gate

Run the same checks as Gitea from the repository root on Linux with Nix flakes
enabled and KVM available to the Nix builder.

```sh
nix flake check --no-update-lock-file --no-write-lock-file -L
```

For a quicker iteration, build a single check, for example
`nix build --no-link -L .#checks.x86_64-linux.render`.

| Check | What it exercises |
| --- | --- |
| `gate` | Release build and Rust unit tests, including radix tree comparisons against a linear matcher, session persistence and upstream selection |
| `render` | Nix option descriptions, invalid declarations, generated Rust values and typed references |
| `service` | Shared workers, listener isolation, shutdown and bind failure recovery, routing, network restrictions and upstream forwarding |
| `login` | Browser login, policy enforcement, restart, TLS resumption, streaming and HTTP/3 |
| `dns01` | Wildcard issuance, renewal with an open connection and recovery from an invalid replacement |

The VM tests use local fixtures. No production certificates, DNS credentials or
identity provider accounts are needed. Nix can reuse successful check outputs
when their inputs are unchanged.

## Publishing

[Gitea](https://git.krusllee.com:19443/pllee/gate) is the source of truth.
A push to `main` runs [CI](.gitea/workflows/ci.yml) on the NixOS runner.
After the checks pass, the workflow verifies that the tested commit is still
the tip of Gitea's `main` and fast-forwards [GitHub](https://github.com/peigongdsd/gate)
to that commit. A failed check leaves the mirror untouched. Tags and releases
are published separately.

The publish step uses the repository secret `GATE_MIRROR_KEY`, a write-enabled
deploy key for the GitHub mirror. Keep the runner restricted to trusted pushes.
