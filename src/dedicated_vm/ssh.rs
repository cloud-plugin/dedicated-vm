//! Real [`Remote`]: the system `ssh` client with a per-VM key, the pinned host
//! key and a ControlPath Unix socket, K3s and Helm on the VM, and an HTTPS
//! health check of the instance host.
use std::{collections::BTreeMap, net::SocketAddr, path::Path, process::Stdio, time::Duration};

use anyhow::ensure;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::{io::AsyncWriteExt as _, process::Command};

use super::{Failure, Remote, Target};

/// Pinned cluster tooling installed on a VM that does not have it yet.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    /// K3s release channel, for example `v1.35`.
    pub k3s_channel: String,
    /// Helm release, for example `v3.19.0`, and the SHA-256 of its linux-amd64 archive.
    pub helm_version: String,
    pub helm_sha256: String,
}

impl Bootstrap {
    pub fn validate(&self) -> anyhow::Result<()> {
        let version = |value: &str| {
            value.strip_prefix('v').is_some_and(|rest| {
                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            })
        };
        ensure!(
            version(&self.k3s_channel)
                && version(&self.helm_version)
                && super::sha256_hex(&self.helm_sha256),
            "bootstrap needs a k3s_channel, a helm_version and its sha256"
        );
        Ok(())
    }
}

pub struct Ssh {
    bootstrap: Bootstrap,
    health_path: String,
    http: reqwest::Client,
}

impl Ssh {
    pub fn new(bootstrap: Bootstrap, health_path: String) -> anyhow::Result<Self> {
        Ok(Self {
            bootstrap,
            health_path,
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(8))
                .build()?,
        })
    }
}

/// The runner's own credentials for one VM, generated once per instance.
pub struct Keys {
    /// Public client key for `VmRequest.ssh_authorized_key`.
    pub authorized: String,
    /// Host private key for `VmRequest.ssh_host_private_key`; the public half is pinned.
    pub host_private: String,
}

fn alias(instance: &str) -> String {
    format!("spitzli-{instance}")
}

async fn keygen(path: &Path, comment: &str) -> Result<(), Failure> {
    let failed = || Failure::Transient("could not generate an SSH key".into());
    let temporary = path.with_extension("new");
    let _ = std::fs::remove_file(&temporary);
    let _ = std::fs::remove_file(temporary.with_extension("new.pub"));
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(&temporary)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .map_err(|_| failed())?;
    if !status.success() {
        return Err(failed());
    }
    // Public half first: an existing private key always has its public key.
    std::fs::rename(
        temporary.with_extension("new.pub"),
        path.with_extension("pub"),
    )
    .and_then(|()| std::fs::rename(&temporary, path))
    .map_err(|_| failed())
}

/// Ensure the per-VM client key and the host key, and pin the host key.
pub async fn ensure_keys(dir: &Path, instance: &str) -> Result<Keys, Failure> {
    let unwritable = |_| Failure::Transient("runner key directory is not writable".into());
    std::fs::create_dir_all(dir).map_err(unwritable)?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(unwritable)?;
    let comment = alias(instance);
    for name in ["client", "host"] {
        let path = dir.join(name);
        if !path.exists() {
            keygen(&path, &comment).await?;
        }
    }
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .map_err(|_| Failure::Transient("runner key unreadable".into()))
    };
    let host_public = read("host.pub")?;
    let pinned = host_public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    super::write_atomic(
        &dir.join("known_hosts"),
        format!("{comment} {pinned}\n").as_bytes(),
    )
    .map_err(unwritable)?;
    Ok(Keys {
        authorized: read("client.pub")?.trim().to_owned(),
        host_private: read("host")?,
    })
}

/// `ssh` arguments before the remote command: per-VM key, pinned host key
/// under a fixed alias, and a ControlPath Unix socket in the instance directory.
fn arguments(target: &Target<'_>) -> Vec<String> {
    let dir = target.dir;
    let options = [
        format!("IdentityFile={}", dir.join("client").display()),
        "IdentitiesOnly=yes".into(),
        "BatchMode=yes".into(),
        "StrictHostKeyChecking=yes".into(),
        format!("UserKnownHostsFile={}", dir.join("known_hosts").display()),
        "GlobalKnownHostsFile=/dev/null".into(),
        format!("HostKeyAlias={}", alias(target.instance)),
        "HostKeyAlgorithms=ssh-ed25519".into(),
        "ConnectTimeout=10".into(),
        "ServerAliveInterval=15".into(),
        "ServerAliveCountMax=3".into(),
        "ControlMaster=auto".into(),
        format!("ControlPath={}", dir.join("control").display()),
        "ControlPersist=120".into(),
        "LogLevel=ERROR".into(),
    ];
    let mut arguments = vec!["-F".to_owned(), "/dev/null".to_owned()];
    for option in options {
        arguments.extend(["-o".to_owned(), option]);
    }
    arguments.push(format!("root@{}", target.ipv4));
    arguments
}

const CHART: &str = "/run/spitzli/chart.tgz";

/// Store the chart in tmpfs, readable by root only, and verify its digest.
/// All interpolated values are validated: decimal IDs, hostnames, hex digests.
fn upload_script(sha256: &str) -> String {
    format!(
        "set -eu; umask 077; mkdir -p /run/spitzli; cat > {CHART}; \
         echo '{sha256}  {CHART}' | sha256sum -c --status"
    )
}

/// Values from stdin into the Secret `spitzli-env`, then the Helm release.
fn install_script(target: &Target<'_>) -> String {
    let namespace = alias(target.instance);
    format!(
        r#"set -eu
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
k3s kubectl get namespace '{namespace}' >/dev/null 2>&1 || k3s kubectl create namespace '{namespace}' >/dev/null
k3s kubectl apply --server-side --force-conflicts --field-manager=spitzli-runner -f - >/dev/null
helm upgrade --install '{namespace}' {CHART} --namespace '{namespace}' \
  --set-string spitzli.instance='{instance}' --set-string spitzli.host='{host}' \
  --set-string spitzli.generation='{generation}' --set-string spitzli.envSecret=spitzli-env \
  --wait --timeout 10m >/dev/null
rm -f {CHART}"#,
        instance = target.instance,
        host = target.host,
        generation = target.generation,
    )
}

impl Ssh {
    /// Run `script` as root on the VM with `input` on stdin. Only the exit
    /// status is reported; stderr is logged when `log` is set (steps without values).
    async fn run(
        &self,
        target: &Target<'_>,
        script: &str,
        input: &[u8],
        limit: Duration,
        log: bool,
    ) -> Result<(), Failure> {
        let mut child = Command::new("ssh")
            .args(arguments(target))
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // A superseded attempt is aborted; dropping the child must kill ssh.
            // ponytail: tokio exposes no getter, so this is not unit-tested.
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Failure::Transient("ssh is not available".into()))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let write = async move {
            let written = stdin.write_all(input).await;
            drop(stdin);
            written
        };
        let finished = tokio::time::timeout(limit, async {
            tokio::join!(write, child.wait_with_output())
        })
        .await;
        let Ok((_, Ok(output))) = finished else {
            return Err(Failure::Transient("remote step timed out".into()));
        };
        if output.status.success() {
            return Ok(());
        }
        if log {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail = &stderr[stderr.floor_char_boundary(stderr.len().saturating_sub(2000))..];
            tracing::warn!(code = ?output.status.code(), stderr = tail.trim(), "remote step failed");
        } else {
            tracing::warn!(code = ?output.status.code(), "remote step failed");
        }
        Err(Failure::Transient(match output.status.code() {
            Some(255) => "VM unreachable over SSH or host key mismatch".into(),
            _ => "remote step failed".into(),
        }))
    }

    fn bootstrap_script(&self) -> String {
        let Bootstrap {
            k3s_channel,
            helm_version,
            helm_sha256,
        } = &self.bootstrap;
        format!(
            r#"set -eu
cloud-init status --wait >/dev/null 2>&1 || true
if ! command -v k3s >/dev/null 2>&1; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_CHANNEL='{k3s_channel}' sh -s - server --write-kubeconfig-mode 0600
fi
until k3s kubectl get --raw /readyz >/dev/null 2>&1; do sleep 3; done
if ! command -v helm >/dev/null 2>&1; then
  t=$(mktemp -d)
  curl -fsSL -o "$t/helm.tgz" 'https://get.helm.sh/helm-{helm_version}-linux-amd64.tar.gz'
  echo '{helm_sha256}  '"$t/helm.tgz" | sha256sum -c --status
  tar -xzf "$t/helm.tgz" -C "$t" linux-amd64/helm
  install -m 0755 "$t/linux-amd64/helm" /usr/local/bin/helm
  rm -rf "$t"
fi"#
        )
    }
}

/// Start or stop the viewer Deployment. Secrets arrive on stdin; the
/// deployment name is a validated DNS label.
fn viewer_script(target: &Target<'_>, deployment: &str, open: bool) -> String {
    let namespace = alias(target.instance);
    // Serialize remote changes even if the previous SSH client timed out.
    // The suspended chart job must attest the committed role state through
    // its termination message (see README). Never log its output.
    let change = if open {
        format!(
            r#"label=$(k get deployment '{deployment}' -o go-template='{{{{index .spec.template.metadata.labels "spitzli.cloud/viewer"}}}}')
test "$label" = '{deployment}'
test "$(k get cronjob '{deployment}-lock' -o jsonpath='{{.spec.suspend}}')" = true
k apply --server-side --force-conflicts --field-manager=spitzli-runner -f - >/dev/null
k rollout restart deployment '{deployment}' >/dev/null
k scale deployment '{deployment}' --replicas=1 >/dev/null
k rollout status deployment '{deployment}' --timeout=120s >/dev/null"#
        )
    } else {
        format!(
            r#"failed=0
k scale deployment '{deployment}' --replicas=0 >/dev/null || failed=1
k rollout status deployment '{deployment}' --timeout=30s >/dev/null || failed=1
pods=$(k get pods -l 'spitzli.cloud/viewer={deployment}' -o name) || failed=1
if test -n "$pods"; then
  k wait --for=delete pod -l 'spitzli.cloud/viewer={deployment}' --timeout=20s >/dev/null || failed=1
fi
k delete secret spitzli-viewer --ignore-not-found --wait=true --timeout=20s >/dev/null || failed=1
remaining=$(k get secret spitzli-viewer --ignore-not-found -o name) || failed=1
test -z "$remaining" || failed=1
job=spitzli-viewer-lock
k delete job "$job" --ignore-not-found --cascade=foreground --wait=true --timeout=20s >/dev/null
k create job --from='cronjob/{deployment}-lock' "$job" >/dev/null
k wait --for=condition=complete --timeout=75s "job/$job" >/dev/null
uid=$(k get job "$job" -o jsonpath='{{.metadata.uid}}')
test -n "$uid"
proof=$(k get pods -l "batch.kubernetes.io/controller-uid=$uid" --field-selector=status.phase=Succeeded -o jsonpath='{{.items[*].status.containerStatuses[?(@.name=="lock")].state.terminated.message}}')
test "$proof" = 'rolcanlogin=false'
test "$failed" = 0"#
        )
    };
    format!(
        "set -eu\nexport KUBECONFIG=/etc/rancher/k3s/k3s.yaml\nexec 9>/run/spitzli-viewer.lock\nflock -w 10 9\nk() {{ k3s kubectl -n '{namespace}' \"$@\"; }}\n{change}"
    )
}

/// `ssh -N` arguments forwarding `socket` to `upstream`, on its own connection
/// (ssh takes the first value of an option, so these come first).
fn tunnel_arguments(target: &Target<'_>, socket: &Path, upstream: SocketAddr) -> Vec<String> {
    let mut arguments = vec!["-N".to_owned()];
    for option in [
        "ControlMaster=no",
        "ControlPath=none",
        "ExitOnForwardFailure=yes",
        "StreamLocalBindMask=0117",
        "StreamLocalBindUnlink=yes",
    ] {
        arguments.extend(["-o".to_owned(), option.to_owned()]);
    }
    arguments.extend(["-L".to_owned(), format!("{}:{upstream}", socket.display())]);
    arguments.extend(self::arguments(target));
    arguments
}

/// The values as an Opaque Secret; base64 `data` so server-side apply prunes removed keys.
fn secret(name: &str, namespace: &str, env: &BTreeMap<String, String>) -> Vec<u8> {
    let data: BTreeMap<_, _> = env
        .iter()
        .map(|(name, value)| (name, STANDARD.encode(value)))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": name, "namespace": namespace },
        "type": "Opaque",
        "data": data,
    }))
    .expect("secret serializes")
}

impl Remote for Ssh {
    async fn deploy(
        &self,
        target: &Target<'_>,
        chart: &[u8],
        env: &BTreeMap<String, String>,
    ) -> Result<(), Failure> {
        // Fresh VMs accept SSH once cloud-init has installed the pinned host key.
        let mut reachable = Err(Failure::Transient("VM unreachable".into()));
        for _ in 0..30 {
            reachable = self
                .run(target, "true", b"", Duration::from_secs(30), true)
                .await;
            if reachable.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        reachable?;
        let minutes = |n: u64| Duration::from_secs(60 * n);
        self.run(target, &self.bootstrap_script(), b"", minutes(20), true)
            .await?;
        self.run(
            target,
            &upload_script(target.sha256),
            chart,
            minutes(5),
            true,
        )
        .await?;
        let namespace = alias(target.instance);
        self.run(
            target,
            &install_script(target),
            &secret("spitzli-env", &namespace, env),
            minutes(15),
            // Helm and kubectl errors may echo values: log the status only.
            false,
        )
        .await
    }

    async fn healthy(&self, host: &str) -> bool {
        let url = format!("https://{host}{}", self.health_path);
        self.http
            .get(url)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    async fn viewer(
        &self,
        target: &Target<'_>,
        deployment: &str,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> Result<(), Failure> {
        let input = secrets
            .map(|secrets| secret("spitzli-viewer", &alias(target.instance), secrets))
            .unwrap_or_default();
        let script = viewer_script(target, deployment, secrets.is_some());
        // kubectl may echo the Secret on errors: log the status only.
        self.run(target, &script, &input, Duration::from_secs(180), false)
            .await
    }

    fn tunnel(
        &self,
        target: &Target<'_>,
        socket: &Path,
        upstream: SocketAddr,
    ) -> Result<tokio::process::Child, Failure> {
        Command::new("ssh")
            .args(tunnel_arguments(target, socket, upstream))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Failure::Transient("ssh is not available".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_requires_secret_absence_completed_job_and_database_proof() {
        let target = Target {
            instance: "7000000000000001",
            generation: 1,
            host: "",
            ipv4: "",
            dir: Path::new("/tmp"),
            sha256: "",
        };
        let script = viewer_script(&target, "tabularis", false)
            .replace("exec 9>/run/spitzli-viewer.lock", "exec 9>/dev/null")
            .replace("flock -w 10 9", ":");
        let fake = r#"k3s() {
            case "$*" in
                *"get secret"*) echo "$remaining";;
                *"create job"*) test "$missing" = no;;
                *"condition=complete"*) test "$complete" = yes;;
                *"get job"*) echo current;;
                *"controller-uid="*) echo "$proof";;
            esac
        }"#;
        for (remaining, missing, complete, proof, expected) in [
            ("", "no", "yes", "rolcanlogin=false", true),
            (
                "secret/spitzli-viewer",
                "no",
                "yes",
                "rolcanlogin=false",
                false,
            ),
            ("", "yes", "yes", "rolcanlogin=false", false),
            ("", "no", "no", "rolcanlogin=false", false),
            ("", "no", "yes", "rolcanlogin=true", false),
            ("", "no", "yes", "", false),
        ] {
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{fake}\n{script}"))
                .env("remaining", remaining)
                .env("missing", missing)
                .env("complete", complete)
                .env("proof", proof)
                .status()
                .unwrap();
            assert_eq!(status.success(), expected);
        }
    }

    #[test]
    fn scripts_parse_and_ssh_accepts_the_options() {
        let dir = std::env::temp_dir();
        let target = Target {
            instance: "7000000000000001",
            generation: 3,
            host: "acme.apps.example.invalid",
            ipv4: "203.0.113.10",
            dir: &dir,
            sha256: &"a".repeat(64),
        };
        let ssh = Ssh::new(
            Bootstrap {
                k3s_channel: "v1.35".into(),
                helm_version: "v3.19.0".into(),
                helm_sha256: "b".repeat(64),
            },
            "/healthz".into(),
        )
        .unwrap();
        for script in [
            ssh.bootstrap_script(),
            upload_script(target.sha256),
            install_script(&target),
            viewer_script(&target, "tabularis", true),
            viewer_script(&target, "tabularis", false),
        ] {
            let parsed = std::process::Command::new("sh")
                .args(["-n", "-c", &script])
                .status()
                .unwrap();
            assert!(parsed.success(), "{script}");
        }
        // `ssh -G` evaluates the options without connecting.
        let output = std::process::Command::new("ssh")
            .arg("-G")
            .args(arguments(&target))
            .output()
            .unwrap();
        assert!(output.status.success());
        let config = String::from_utf8(output.stdout).unwrap();
        for line in [
            "stricthostkeychecking true",
            "hostkeyalias spitzli-7000000000000001",
            "batchmode yes",
            "identitiesonly yes",
        ] {
            assert!(config.lines().any(|found| found == line), "{line}");
        }

        // The tunnel keeps the pinned host key, skips the control master and
        // binds a Unix socket only the runner and the proxy's group can use.
        let socket = dir.join("7000000000000001.sock");
        let output = std::process::Command::new("ssh")
            .arg("-G")
            .args(tunnel_arguments(
                &target,
                &socket,
                "10.43.200.80:8080".parse().unwrap(),
            ))
            .output()
            .unwrap();
        assert!(output.status.success());
        let config = String::from_utf8(output.stdout).unwrap();
        for line in [
            "stricthostkeychecking true",
            "hostkeyalias spitzli-7000000000000001",
            "controlmaster false",
            "exitonforwardfailure yes",
            "streamlocalbindmask 0117",
            "streamlocalbindunlink yes",
            &format!("localforward {} [10.43.200.80]:8080", socket.display()),
        ] {
            assert!(config.lines().any(|found| found == line), "{line}");
        }
        assert!(
            !config
                .lines()
                .any(|found| found.starts_with("controlpath "))
        );
    }

    #[test]
    fn values_reach_the_secret_only_base64_encoded() {
        let env = BTreeMap::from([("TOKEN".to_owned(), "line one\nline 'two'".to_owned())]);
        let secret: serde_json::Value =
            serde_json::from_slice(&secret("spitzli-env", "ns", &env)).unwrap();
        assert_eq!(
            secret["data"]["TOKEN"],
            STANDARD.encode("line one\nline 'two'")
        );
        assert!(secret.get("stringData").is_none());
    }
}
