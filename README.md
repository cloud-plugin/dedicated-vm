# Dedicated VM runner for Spitzli Cloud

`dedicated-vm-runner` implements the instance runner protocol v2 of
[Spitzli Cloud Core](https://github.com/spitzli/cloud) with one dedicated VM
per instance. It is provider-agnostic: it holds no vendor API token and talks
to any VM, DNS and (optionally) bucket provider over gRPC, for example
[hetzner](https://github.com/cloud-plugin/hetzner) and
[cloudflare](https://github.com/cloud-plugin/cloudflare). Only the runner
holds SSH access to the VMs, with pinned host keys; workloads run on K3s and
are installed with Helm.

## Build and run

The crate pins Core's `wire` and `plugin-server` crates to a Git revision. It
needs `ssh` on the host.

```sh
cargo build --locked --release
target/release/dedicated-vm-runner --config /etc/spitzli/dedicated-vm.yml
```

Bind it in Core's `cloud.yml` as a `saas_runners` alias with the same token
file, and let offerings select it with `target.runner: <alias>`.

```yaml
listen: 127.0.0.1:8181
token_file: /run/spitzli/runner/token        # same as saas_runners.<alias>.token_file
state_dir: /var/lib/spitzli/dedicated-vm     # private, 0700
vm:
  endpoint: http://127.0.0.1:8791
  rpc_token_file: /run/hetzner/rpc
dns:
  endpoint: http://127.0.0.1:8793
  rpc_token_file: /run/cloudflare/rpc
bucket:                                      # optional
  endpoint: http://127.0.0.1:8794
  rpc_token_file: /run/r2/rpc
bootstrap:
  k3s_channel: v1.35
  helm_version: v3.19.0
  helm_sha256: "<sha256 of helm-v3.19.0-linux-amd64.tar.gz>"
health_path: /healthz
```

See [the example settings](manifests/dedicated-vm/config.example.yml).

## Apply

`PUT /v2/instances/<id>` checks the bearer token, the descriptor and
`idempotency-key: <id>-<generation>`. For a new generation, or after a restart
or a reported failure, it fetches the artifact and the values from Core while
the PUT is open, verifies the artifact's SHA-256 and works in the background.
It answers `202 {"progress": ...}` while working and `200` with
`x-spitzli-generation` when done. A newer generation aborts the running
attempt; an older one, or an apply after a deletion, returns 409. Only the
`helm` engine is supported; other engines and provider refusals return 422,
other failures 503.

1. Generate a per-VM SSH client key and an ed25519 host key once, and pin the
   host key in the instance's `known_hosts`.
2. `Ensure` the VM with the offering's `vm_profile`, the client key and the
   host private key, until it runs with an IPv4 address.
3. `EnsureAddress` for the host label (the host without the offering's
   `address_domain`).
4. Connect with `ssh` (`StrictHostKeyChecking=yes`), wait for cloud-init,
   install the K3s channel and the checksum-verified Helm release if missing,
   upload the chart to tmpfs and verify its digest. Apply the values as the
   Secret `spitzli-env` and run `helm upgrade --install spitzli-<id> --wait`.
5. Wait until `https://<host><health_path>` answers 2xx.

The chart receives `spitzli.instance`, `spitzli.host`, `spitzli.generation`
and `spitzli.envSecret` and should load its environment with
`envFrom: [{secretRef: {name: spitzli-env}}]`. The runner never writes values
to its state or logs.

### Deployment-owned values

Use the optional `env_files` mapping to supply values that Core cannot set,
such as pull credentials for private GHCR images. Each path points to a file
on the runner host. **Every instance served by this runner receives these
values** in its `spitzli-env` Secret.

```yaml
env_files:
  REGISTRY_USER: /run/spitzli/registry-user
  REGISTRY_TOKEN: /run/spitzli/registry-token
```

Names must match `[A-Z_][A-Z0-9_]{0,127}`. At the start of each apply attempt,
the runner reads the files as UTF-8 and strips trailing CR and LF characters.
Rotated values take effect on the next apply. A matching name from Core
returns 422. An unreadable file returns 503.

## Delete

`DELETE /v2/instances/<id>` removes the DNS address, then the VM until the
provider reports it absent (verified with `Observe`), then the instance's
buckets until the list is empty. It answers 204 with
`x-spitzli-report: {"dns":"absent","server":"absent","storage":"absent"}` and
removes the instance's keys. A provider refusal returns 422, so Core keeps the
deletion open.

## State and logs

Each instance has a small JSON record in `state_dir` (generation, kind,
progress, done), written atomically, so a restarted runner resumes and replays
finished answers. Logs carry `request_id`, `instance`, `generation`, `job` and
`kind`.

## Licence

Apache-2.0
