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
`envFrom: [{secretRef: {name: spitzli-env}}]`. Values never reach the runner's
disk or logs.

## Delete

`DELETE /v2/instances/<id>` removes the DNS address, then the VM until the
provider reports it absent (verified with `Observe`), then the instance's
buckets until the list is empty. It answers 204 with
`x-spitzli-report: {"dns":"absent","server":"absent","storage":"absent"}` and
removes the instance's keys. A provider refusal returns 422, so Core keeps the
deletion open.

## Database viewer tunnels

With the optional `viewer` settings the runner opens SSH tunnels for the
database-viewer proxy (Spitzli ADR 0010). Core refuses the viewer for SaaS
offerings; operators of customer instances reach a database only after the
customer has approved it in Core.

```yaml
viewer:
  token_file: /run/spitzli/runner/viewer-token   # the proxy's own secret
  socket_dir: /run/spitzli/viewer                # runner's user, socket_group, mode 0750
  socket_group: 990                              # the proxy's group id
  upstream: 10.43.200.80:8080                    # viewer Service inside the VM
  deployment: tabularis
  idle_seconds: 300                              # runner-side idle timeout
```

The runner checks `socket_dir` at start (a directory of its own user and
`socket_group`, mode 0750) and refuses to start otherwise, so no other user
can place a socket there.

Only instances whose last apply job carried Core's `"viewer": true` get
tunnels. Core sets it for offerings that include the viewer and have no SaaS
mode; the runner keeps it in the instance record and answers 403 without it.

`PUT /v2/instances/<id>/viewer {"secrets": {...}}` needs the proxy's bearer
token and a finished deployment (409 otherwise). The secrets must be exactly
`TABULARIS_KEY_ID` (DNS label, at most 32 characters),
`TABULARIS_PROXY_SECRET` and `TABULARIS_READER_PASSWORD` (43 base64url
characters each) and `TABULARIS_READER_VERIFIER` (a `SCRAM-SHA-256$` verifier);
anything else is 400. The runner adds a fixed `PGOPTIONS` (read-only
transactions, statement, lock and idle timeouts), stores everything as the
Secret `spitzli-viewer` in `spitzli-<id>` once the `deployment` exists, restarts it (so a
rotated key takes effect), waits for one ready replica and forwards
`<socket_dir>/<id>.sock` to `upstream` with `ssh -N` over the instance's
pinned host key, on its own connection without the control master. If the
viewer or the tunnel does not start, the runner scales it back to zero and
removes the Secret. The socket has mode 0660; there are no TCP ports. It
answers `200 {"socket": ...}`. A repeated `PUT` with the same secrets only
renews the tunnel's idle timer; changed secrets reopen it.

### Mandatory chart contract

The chart starts at zero replicas. Label the viewer pods
`spitzli.cloud/viewer=<deployment>` and provide a suspended CronJob named
`<deployment>-lock`. Its container `lock` runs the Tabularis plugin's
`sql/lock-reader.sh` using an independent owner connection and
`TABULARIS_READER_ROLE`. It sets NOLOGIN, commits, then checks pg_roles
in a new connection. Only a false rolcanlogin produces the termination
message `rolcanlogin=false`. Keep the Job and its Pod until verified.
The VM needs flock to serialize remote changes across SSH timeouts.

`DELETE` closes the tunnel, scales down, waits for viewer pods to exit and
confirms the Secret is absent. It starts the lock Job and requires completion
and the exact proof from a successful Pod belonging to the new Job UID.
Failure returns 503. A private `viewer-pending` file in the instance directory
precedes any remote start. Failed starts, interrupted requests, idle tunnels,
dead SSH connections and runner restarts trigger cleanup. The runner logs
failures, retries on subsequent sweeps and requires cleanup before reopening
a pending viewer. Confirmed VM deletion also clears the marker. Viewer
credentials are never written to runner state or logs.

## State and logs

Each instance has a small JSON record in `state_dir` (generation, kind,
progress, done, Core's viewer permission and, once deployed, the VM's IPv4 address), written atomically, so a restarted runner resumes and replays
finished answers. Logs carry `request_id`, `instance`, `generation`, `job` and
`kind`.

## Licence

Apache-2.0
