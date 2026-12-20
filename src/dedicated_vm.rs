//! dedicated-vm runner: Core's instance runner protocol v2 (ADR 0009) with one
//! dedicated VM per instance.
//!
//! Core's `instances-worker` calls `PUT` and `DELETE /v2/instances/<id>` on
//! this loopback listener. Work runs asynchronously per instance and
//! generation; Core polls with repeated requests and sees `202 {progress}`
//! until the runner answers `200`/`204` with the echoed generation. The VM,
//! DNS and bucket providers are reached as gRPC clients with their RPC
//! credentials; this process never holds a vendor API token. SSH and Helm run
//! behind [`Remote`].
//!
//! Values are fetched once per started attempt while Core's PUT is open and
//! live only in the memory of that attempt. The durable state per instance is
//! a small JSON record (generation, kind, progress, done) plus the runner's
//! own per-VM SSH client key and pinned host key.
//!
//! With `viewer` set, the database-viewer proxy (ADR 0010) opens a tunnel per
//! instance: `PUT /v2/instances/<id>/viewer` stores the viewer's Secret on the
//! VM, scales the viewer up and forwards the Unix socket
//! `<socket_dir>/<id>.sock` over the pinned SSH connection to the viewer
//! Service inside the VM. `DELETE` closes it again, and so does the runner
//! after `viewer.idle_seconds` without a renewing `PUT`. Only instances whose
//! apply job carried Core's `viewer` flag (an offering without SaaS mode that
//! includes the viewer) get tunnels.
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::{Path as UrlPath, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::put,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tonic::{Code, Request, Status, transport::Channel};
use tracing::Instrument as _;
use url::{Host, Url};
use wire::{
    bucket::{BucketRequest, buckets_client::BucketsClient},
    dns::{AddressRef, AddressRequest, dns_client::DnsClient},
    provider_common::RequestContext,
    vm::{VmRequest, VmState, virtual_machines_client::VirtualMachinesClient},
};

pub mod ssh;

#[cfg(test)]
mod tests;

/// Progress codes Core accepts with 202.
const SERVER: &str = "server";
const DNS: &str = "dns";
const DEPLOY: &str = "deploy";
const HEALTH: &str = "health";
const DNS_REMOVAL: &str = "dns_removal";
const SERVER_REMOVAL: &str = "server_removal";
const STORAGE_REMOVAL: &str = "storage_removal";

/// Exact deletion report Core requires with 204.
pub const ABSENT: &str = r#"{"dns":"absent","server":"absent","storage":"absent"}"#;
/// Largest artifact Core stores for a plan.
const ARTIFACT_LIMIT: usize = 16 * 1024 * 1024;

/// Rounds of [`Runner::poll`] before a waiting step counts as failed.
const SERVER_ROUNDS: u32 = 180;
const HEALTH_ROUNDS: u32 = 120;
const REMOVAL_ROUNDS: u32 = 60;
/// Polls before a pending storage removal is retried.
const STORAGE_RETRY_ROUNDS: u32 = 12;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Loopback address Core's `saas_runners.<alias>.endpoint` points at.
    pub listen: SocketAddr,
    /// The same secret as Core's `saas_runners.<alias>.token_file`.
    pub token_file: PathBuf,
    /// Private directory (0700) for state records, SSH keys and control sockets.
    pub state_dir: PathBuf,
    pub vm: Endpoint,
    pub dns: Endpoint,
    /// Optional bucket provider whose owned buckets are removed with the instance.
    #[serde(default)]
    pub bucket: Option<Endpoint>,
    pub bootstrap: ssh::Bootstrap,
    /// HTTPS path on the instance host that answers 2xx once the workload is up.
    #[serde(default = "default_health_path")]
    pub health_path: String,
    /// Optional tunnels for the database-viewer proxy.
    #[serde(default)]
    pub viewer: Option<Viewer>,
}

fn default_health_path() -> String {
    "/healthz".into()
}

/// Tunnels for the database-viewer proxy (ADR 0010).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Viewer {
    /// The proxy's own secret; Core's runner token does not open tunnels.
    pub token_file: PathBuf,
    /// One `<instance>.sock` per open tunnel (mode 0660); share the directory
    /// with the proxy's group only.
    pub socket_dir: PathBuf,
    /// The viewer Service inside the VM's cluster, for example `10.43.200.80:8080`.
    pub upstream: SocketAddr,
    /// The viewer Deployment in the instance namespace; the chart keeps it at
    /// zero replicas.
    #[serde(default = "default_viewer_deployment")]
    pub deployment: String,
    /// The proxy's group: `socket_dir` must be owned by the runner, belong to
    /// this group and have mode 0750, so nobody else can place sockets there.
    pub socket_group: u32,
    /// Seconds without a renewing `PUT` before the runner closes a tunnel
    /// itself (the proxy renews every minute).
    #[serde(default = "default_viewer_idle")]
    pub idle_seconds: u64,
}

fn default_viewer_deployment() -> String {
    "tabularis".into()
}

fn default_viewer_idle() -> u64 {
    300
}

impl Viewer {
    /// `socket_dir` exists, is a directory owned by this process's user and
    /// `socket_group`, with mode 0750.
    fn check_socket_dir(&self) -> anyhow::Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::fs::symlink_metadata(&self.socket_dir)
            .with_context(|| format!("viewer.socket_dir {}", self.socket_dir.display()))?;
        // The owner of /proc/self is this process's effective user.
        let user = std::fs::metadata("/proc/self")?.uid();
        ensure!(
            dir.is_dir()
                && dir.uid() == user
                && dir.gid() == self.socket_group
                && dir.mode() & 0o7777 == 0o750,
            "viewer.socket_dir must be a directory of the runner's user and viewer.socket_group with mode 0750"
        );
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub endpoint: Url,
    pub rpc_token_file: PathBuf,
}

impl Settings {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.listen.ip().is_loopback(),
            "the runner listens on loopback only"
        );
        // ssh control sockets live below the state directory (108-byte limit).
        ensure!(
            self.state_dir.is_absolute() && self.state_dir.as_os_str().len() <= 64,
            "state_dir must be an absolute path of at most 64 bytes"
        );
        ensure!(
            self.health_path.starts_with('/')
                && self.health_path.len() <= 256
                && self
                    .health_path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b)),
            "invalid health_path"
        );
        if let Some(viewer) = &self.viewer {
            // `<socket_dir>/<19 digits>.sock` stays below the 108-byte socket limit.
            ensure!(
                viewer.socket_dir.is_absolute() && viewer.socket_dir.as_os_str().len() <= 80,
                "viewer.socket_dir must be an absolute path of at most 80 bytes"
            );
            ensure!(
                dns_label(&viewer.deployment),
                "viewer.deployment must be a DNS label"
            );
            ensure!(
                !viewer.upstream.ip().is_unspecified() && viewer.upstream.port() != 0,
                "viewer.upstream needs an address and a port"
            );
            ensure!(
                (60..=86_400).contains(&viewer.idle_seconds),
                "viewer.idle_seconds must be between 60 and 86400"
            );
        }
        for endpoint in [Some(&self.vm), Some(&self.dns), self.bucket.as_ref()]
            .into_iter()
            .flatten()
        {
            let url = &endpoint.endpoint;
            let local = match url.host() {
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            ensure!(
                (url.scheme() == "https" || (url.scheme() == "http" && local))
                    && url.username().is_empty()
                    && url.password().is_none(),
                "provider endpoints need loopback HTTP or HTTPS"
            );
        }
        self.bootstrap.validate()
    }
}

/// Why an attempt stopped. Messages are operator-facing and never contain values.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// A provider or the request itself refuses for good: Core pauses (4xx).
    Refused(String),
    /// Retry later with a new attempt (503).
    Transient(String),
}

impl Failure {
    fn status(status: &Status, what: &str) -> Self {
        let message = format!("{what}: {:?} {}", status.code(), status.message());
        match status.code() {
            Code::InvalidArgument
            | Code::FailedPrecondition
            | Code::PermissionDenied
            | Code::AlreadyExists
            | Code::Unauthenticated
            | Code::Unimplemented
            | Code::OutOfRange => Self::Refused(message),
            _ => Self::Transient(message),
        }
    }
}

/// What the runner needs to reach one VM and roll out one generation.
pub struct Target<'a> {
    pub instance: &'a str,
    pub generation: i64,
    pub host: &'a str,
    pub ipv4: &'a str,
    /// Per-instance directory with the SSH client key and the pinned host key.
    pub dir: &'a Path,
    pub sha256: &'a str,
}

/// Remote steps on the instance VM: SSH bootstrap and Helm, and the public
/// health check. One real implementation ([`ssh::Ssh`]) and a test fake.
pub trait Remote: Send + Sync + 'static {
    /// Bootstrap the cluster if needed, store `env` as the Secret
    /// `spitzli-env` and `helm upgrade --install` the chart.
    fn deploy(
        &self,
        target: &Target<'_>,
        chart: &[u8],
        env: &BTreeMap<String, String>,
    ) -> impl Future<Output = Result<(), Failure>> + Send;
    fn healthy(&self, host: &str) -> impl Future<Output = bool> + Send;
    /// Store `secrets` as the Secret `spitzli-viewer` and scale `deployment`
    /// to one ready replica; with `None` scale it to zero and remove the Secret.
    fn viewer(
        &self,
        target: &Target<'_>,
        deployment: &str,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> impl Future<Output = Result<(), Failure>> + Send;
    /// Forward the Unix socket `socket` to `upstream` inside the VM. The child
    /// is killed when dropped.
    fn tunnel(
        &self,
        target: &Target<'_>,
        socket: &Path,
        upstream: SocketAddr,
    ) -> Result<tokio::process::Child, Failure>;
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Apply,
    Delete,
}

/// Durable per-instance record. Never holds values or tokens.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub generation: i64,
    pub kind: Kind,
    pub progress: String,
    pub done: bool,
    /// The VM's address, kept for viewer tunnels once it has been deployed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    /// Core allowed database-viewer tunnels in the last apply job.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub viewer: bool,
}

/// In-memory state of the current attempt for a record.
#[derive(Debug)]
enum Run {
    /// Nothing running: new, finished, or interrupted by a restart.
    Idle,
    /// The attempt's task; kept whole so a superseding request can await its end.
    Running(tokio::task::JoinHandle<()>),
    Failed(Failure),
    /// Incomplete deletion (storage still emptying); try again after this.
    Wait(Instant),
}

struct Slot {
    record: Record,
    run: Run,
}

/// Answer to one Core request for a slot.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Start,
    Progress(String),
    Ready,
    Deleted,
    /// Older generation or an apply after deletion: Core retries.
    Conflict,
    Refused,
    Failed,
}

/// The protocol state machine; pure so it can be tested on its own.
fn decide(slot: Option<&Slot>, kind: Kind, generation: i64, now: Instant) -> Answer {
    let Some(slot) = slot else {
        return Answer::Start;
    };
    let record = &slot.record;
    if record.generation > generation || (record.kind == Kind::Delete && kind == Kind::Apply) {
        return Answer::Conflict;
    }
    if record.generation < generation || record.kind != kind {
        return Answer::Start;
    }
    if record.done {
        return match kind {
            Kind::Apply => Answer::Ready,
            Kind::Delete => Answer::Deleted,
        };
    }
    match &slot.run {
        Run::Running(_) => Answer::Progress(record.progress.clone()),
        Run::Wait(until) if now < *until => Answer::Progress(record.progress.clone()),
        Run::Failed(Failure::Refused(_)) => Answer::Refused,
        Run::Failed(Failure::Transient(_)) => Answer::Failed,
        Run::Idle | Run::Wait(_) => Answer::Start,
    }
}

/// Validated, non-secret part of Core's request body.
#[derive(Deserialize)]
struct Descriptor {
    instance: String,
    generation: i64,
    host: String,
    job: String,
    deploy: Deploy,
    target: TargetSpec,
    #[serde(default)]
    values_url: Option<Url>,
    #[serde(default)]
    values_token: Option<String>,
    /// Core's permission for database-viewer tunnels (ADR 0010); absent is no.
    #[serde(default)]
    viewer: bool,
}

#[derive(Deserialize)]
struct Deploy {
    engine: String,
    #[serde(default)]
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct TargetSpec {
    vm_profile: String,
    address_domain: String,
}

fn decimal_id(value: &str) -> bool {
    (1..=19).contains(&value.len())
        && !value.starts_with('0')
        && value.bytes().all(|b| b.is_ascii_digit())
}

fn dns_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The viewer Secret: exactly these names, each in its expected format.
fn viewer_secrets_valid(secrets: &BTreeMap<String, String>) -> bool {
    let token = |value: &str| {
        value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let base64 = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    };
    let verifier = |value: &str| {
        let Some(rest) = value.strip_prefix("SCRAM-SHA-256$") else {
            return false;
        };
        let Some((head, keys)) = rest.split_once('$') else {
            return false;
        };
        let Some((iterations, salt)) = head.split_once(':') else {
            return false;
        };
        let Some((stored, server)) = keys.split_once(':') else {
            return false;
        };
        value.len() <= 256
            && iterations.parse::<u32>().is_ok_and(|n| n >= 4096)
            && [salt, stored, server].into_iter().all(base64)
    };
    let names = [
        "TABULARIS_KEY_ID",
        "TABULARIS_PROXY_SECRET",
        "TABULARIS_READER_PASSWORD",
        "TABULARIS_READER_VERIFIER",
    ];
    secrets.len() == names.len()
        && secrets.iter().all(|(name, value)| match name.as_str() {
            "TABULARIS_KEY_ID" => value.len() <= 32 && dns_label(value),
            "TABULARIS_PROXY_SECRET" | "TABULARIS_READER_PASSWORD" => token(value),
            "TABULARIS_READER_VERIFIER" => verifier(value),
            _ => false,
        })
}

/// Connection options the viewer passes to PostgreSQL: read-only and short
/// statements by default (the reader role sets the same defaults).
const VIEWER_PGOPTIONS: &str = "-c default_transaction_read_only=on -c statement_timeout=15s \
    -c lock_timeout=2s -c idle_in_transaction_session_timeout=30s";

fn env_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Descriptor {
    /// Customer host label: `host` is exactly `<label>.<address_domain>`.
    fn label(&self) -> Option<&str> {
        self.host
            .strip_suffix(&self.target.address_domain)?
            .strip_suffix('.')
            .filter(|label| dns_label(label))
    }

    fn valid(&self, path: &str) -> bool {
        self.instance == path
            && decimal_id(&self.instance)
            && decimal_id(&self.job)
            && self.generation > 0
            && self.host.len() <= 253
            && self.host.split('.').all(dns_label)
            && self.label().is_some()
            && dns_label(&self.target.vm_profile)
    }
}

struct Providers {
    vm: VirtualMachinesClient<Channel>,
    vm_token: PathBuf,
    dns: DnsClient<Channel>,
    dns_token: PathBuf,
    bucket: Option<(BucketsClient<Channel>, PathBuf)>,
}

fn channel(endpoint: &Endpoint) -> anyhow::Result<Channel> {
    Ok(Channel::from_shared(endpoint.endpoint.to_string())?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(90))
        .connect_lazy())
}

/// A provider request carrying its RPC credential, reread for rotation.
async fn rpc<T>(token: &Path, message: T) -> Result<Request<T>, Failure> {
    let token = crate::secret(token)
        .await
        .map_err(|_| Failure::Transient("provider RPC credential unavailable".into()))?;
    let mut request = Request::new(message);
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| Failure::Refused("invalid provider RPC credential".into()))?;
    value.set_sensitive(true);
    request.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::try_from(value.as_bytes())
            .map_err(|_| Failure::Refused("invalid provider RPC credential".into()))?,
    );
    Ok(request)
}

/// An open viewer tunnel: the ssh child, when a `PUT` last renewed it and a
/// digest of the Secret it was opened with.
struct Tunnel {
    child: tokio::process::Child,
    renewed: Instant,
    secrets: [u8; 32],
}

type TunnelSlot = Arc<Mutex<Option<Tunnel>>>;

/// One attempt's non-secret parameters.
struct Job {
    instance: String,
    generation: i64,
    request_id: String,
    host: String,
    label: String,
    profile: String,
    sha256: String,
    dir: PathBuf,
}

impl Job {
    fn context(&self) -> Option<RequestContext> {
        Some(RequestContext {
            request_id: self.request_id.clone(),
        })
    }

    fn vm(&self) -> VmRequest {
        VmRequest {
            installation_id: self.instance.clone(),
            context: self.context(),
            host_label: self.label.clone(),
            profile: self.profile.clone(),
            ..Default::default()
        }
    }

    fn address(&self) -> AddressRef {
        AddressRef {
            installation_id: self.instance.clone(),
            context: self.context(),
            host_label: self.label.clone(),
        }
    }
}

pub struct Runner<R> {
    token_file: PathBuf,
    state_dir: PathBuf,
    providers: Providers,
    remote: R,
    http: reqwest::Client,
    slots: Mutex<HashMap<String, Slot>>,
    viewer: Option<Viewer>,
    /// Viewer tunnels by instance. The map lock is held briefly; an
    /// instance's own lock while its tunnel opens or closes. Lock order: an
    /// instance's tunnel before `slots`.
    tunnels: Mutex<HashMap<String, TunnelSlot>>,
    /// Delay between rounds of a waiting step.
    pub(crate) poll: Duration,
}

/// Write a file atomically (temporary file, fsync, rename).
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let temporary = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode_private()
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

trait ModePrivate {
    fn mode_private(&mut self) -> &mut Self;
}

impl ModePrivate for std::fs::OpenOptions {
    fn mode_private(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
    }
}

impl<R: Remote> Runner<R> {
    pub async fn open(settings: &Settings, remote: R) -> anyhow::Result<Self> {
        settings.validate()?;
        crate::secret(&settings.token_file)
            .await
            .context("read the runner token")?;
        std::fs::create_dir_all(&settings.state_dir).context("create the state directory")?;
        std::fs::set_permissions(
            &settings.state_dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let mut slots = HashMap::new();
        for entry in std::fs::read_dir(&settings.state_dir)? {
            let path = entry?.path();
            let Some(instance) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".json"))
                .filter(|id| decimal_id(id))
            else {
                continue;
            };
            let record: Record = serde_json::from_slice(&std::fs::read(&path)?)
                .with_context(|| format!("invalid state record for instance {instance}"))?;
            slots.insert(
                instance.to_owned(),
                Slot {
                    record,
                    run: Run::Idle,
                },
            );
        }
        // The marker is written before the first remote mutation. After a
        // crash there is no live tunnel, so reap every unfinished viewer.
        let mut tunnels = HashMap::new();
        for instance in slots.keys() {
            if settings
                .state_dir
                .join(instance)
                .join("viewer-pending")
                .try_exists()?
            {
                tunnels.insert(instance.clone(), TunnelSlot::default());
            }
        }
        let providers = Providers {
            vm: VirtualMachinesClient::new(channel(&settings.vm)?),
            vm_token: settings.vm.rpc_token_file.clone(),
            dns: DnsClient::new(channel(&settings.dns)?),
            dns_token: settings.dns.rpc_token_file.clone(),
            bucket: settings
                .bucket
                .as_ref()
                .map(|bucket| {
                    anyhow::Ok((
                        BucketsClient::new(channel(bucket)?),
                        bucket.rpc_token_file.clone(),
                    ))
                })
                .transpose()?,
        };
        Ok(Self {
            token_file: settings.token_file.clone(),
            state_dir: settings.state_dir.clone(),
            providers,
            remote,
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(20))
                .build()?,
            slots: Mutex::new(slots),
            viewer: settings
                .viewer
                .clone()
                .map(|viewer| viewer.check_socket_dir().map(|()| viewer))
                .transpose()?,
            tunnels: Mutex::new(tunnels),
            poll: Duration::from_secs(5),
        })
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let mut router = Router::new().route(
            "/v2/instances/{instance}",
            put(apply::<R>).delete(delete::<R>),
        );
        if self.viewer.is_some() {
            router = router.route(
                "/v2/instances/{instance}/viewer",
                put(open_viewer::<R>).delete(close_viewer::<R>),
            );
        }
        router.with_state(self.clone())
    }

    fn record_path(&self, instance: &str) -> PathBuf {
        self.state_dir.join(format!("{instance}.json"))
    }

    fn instance_dir(&self, instance: &str) -> PathBuf {
        self.state_dir.join(instance)
    }

    fn persist(&self, instance: &str, record: &Record) -> Result<(), Failure> {
        let bytes = serde_json::to_vec(record).expect("record serializes");
        write_atomic(&self.record_path(instance), &bytes).map_err(|error| {
            tracing::error!(error = %error, "could not persist the instance record");
            Failure::Transient("runner state is not writable".into())
        })
    }

    /// Change the record of the attempt that still owns the slot.
    async fn update(
        &self,
        job: &Job,
        kind: Kind,
        change: impl FnOnce(&mut Record),
    ) -> Result<(), Failure> {
        let mut slots = self.slots.lock().await;
        let Some(slot) = slots
            .get_mut(&job.instance)
            .filter(|slot| slot.record.generation == job.generation && slot.record.kind == kind)
        else {
            return Err(Failure::Transient("attempt superseded".into()));
        };
        change(&mut slot.record);
        let record = slot.record.clone();
        drop(slots);
        self.persist(&job.instance, &record)
    }

    async fn progress(&self, job: &Job, kind: Kind, code: &str) -> Result<(), Failure> {
        tracing::info!(progress = code, "instance progress");
        self.update(job, kind, |record| record.progress = code.into())
            .await
    }

    async fn finish(&self, job: &Job, kind: Kind, outcome: Result<bool, Failure>) {
        let mut slots = self.slots.lock().await;
        let Some(slot) = slots
            .get_mut(&job.instance)
            .filter(|slot| slot.record.generation == job.generation && slot.record.kind == kind)
        else {
            return;
        };
        match outcome {
            Ok(true) => {
                slot.record.done = true;
                slot.run = Run::Idle;
                tracing::info!(kind = ?kind, "instance attempt finished");
            }
            Ok(false) => {
                slot.run = Run::Wait(Instant::now() + self.poll * STORAGE_RETRY_ROUNDS);
                tracing::info!(progress = %slot.record.progress, "instance deletion still pending");
            }
            Err(failure) => {
                tracing::warn!(failure = ?failure, "instance attempt failed");
                slot.run = Run::Failed(failure);
            }
        }
        let record = slot.record.clone();
        drop(slots);
        let _ = self.persist(&job.instance, &record);
    }

    /// Values and artifact for this attempt, fetched while Core's PUT is open.
    async fn fetch(
        &self,
        descriptor: &Descriptor,
        sha256: &str,
    ) -> Result<(BTreeMap<String, String>, Vec<u8>), Failure> {
        let (Some(values_url), Some(token)) = (&descriptor.values_url, &descriptor.values_token)
        else {
            return Err(Failure::Refused("apply request without values".into()));
        };
        let local = matches!(values_url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback());
        if !local
            || values_url.scheme() != "http"
            || values_url.path() != format!("/v2/jobs/{}/values", descriptor.job)
            || !sha256_hex(token)
        {
            return Err(Failure::Refused("values URL is not Core's loopback".into()));
        }
        let artifact_url = values_url
            .join(&format!("/v2/jobs/{}/artifact", descriptor.job))
            .map_err(|_| Failure::Refused("invalid artifact URL".into()))?;
        let get = |url: Url| self.http.get(url).bearer_auth(token).send();
        let unavailable = |what: &str| Failure::Transient(format!("{what} unavailable"));

        let response = get(artifact_url)
            .await
            .map_err(|_| unavailable("artifact"))?;
        if !response.status().is_success() {
            return Err(unavailable("artifact"));
        }
        let chart = response
            .bytes()
            .await
            .map_err(|_| unavailable("artifact"))?;
        let digest = hex::encode(ring::digest::digest(&ring::digest::SHA256, &chart));
        if chart.len() > ARTIFACT_LIMIT || digest != sha256 {
            return Err(Failure::Refused("artifact digest mismatch".into()));
        }

        #[derive(Deserialize)]
        struct Values {
            values: BTreeMap<String, String>,
        }
        let response = get(values_url.clone())
            .await
            .map_err(|_| unavailable("values"))?;
        if !response.status().is_success() {
            return Err(unavailable("values"));
        }
        let values: Values = response.json().await.map_err(|_| unavailable("values"))?;
        if !values.values.keys().all(|name| env_name(name)) {
            return Err(Failure::Refused("invalid value name".into()));
        }
        Ok((values.values, chart.to_vec()))
    }

    async fn handle(
        self: Arc<Self>,
        kind: Kind,
        instance: String,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        if !self.authorized(&headers).await {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let Ok(descriptor) = serde_json::from_slice::<Descriptor>(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let key = headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok());
        if !descriptor.valid(&instance)
            || key
                != Some(&format!(
                    "{}-{}",
                    descriptor.instance, descriptor.generation
                ))
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let request_id = headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .filter(|id| {
                (8..=128).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
            .unwrap_or_default()
            .to_owned();
        if request_id.is_empty() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let span = tracing::info_span!(
            "instance_request",
            request_id,
            instance,
            generation = descriptor.generation,
            job = descriptor.job,
            kind = ?kind,
        );
        self.respond(kind, descriptor, request_id)
            .instrument(span)
            .await
    }

    async fn authorized(&self, headers: &HeaderMap) -> bool {
        authorized(&self.token_file, headers).await
    }

    async fn respond(
        self: Arc<Self>,
        kind: Kind,
        descriptor: Descriptor,
        request_id: String,
    ) -> Response {
        let generation = descriptor.generation;
        // ponytail: one lock for all instances, held while values load over loopback;
        // per-instance locks if one runner serves many busy instances.
        let mut slots = self.slots.lock().await;
        let slot = slots.get_mut(&descriptor.instance);
        let answer = decide(slot.as_deref(), kind, generation, Instant::now());
        let echo = |status: StatusCode| {
            let mut response = status.into_response();
            response
                .headers_mut()
                .insert("x-spitzli-generation", HeaderValue::from(generation));
            response
        };
        let progress = |code: &str| {
            let mut response = echo(StatusCode::ACCEPTED);
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            *response.body_mut() = serde_json::json!({ "progress": code }).to_string().into();
            response
        };
        let refuse = |failure: Failure| {
            tracing::warn!(failure = ?failure, "instance request refused");
            match failure {
                Failure::Refused(_) => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
                Failure::Transient(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        };
        match answer {
            Answer::Progress(code) => return progress(&code),
            Answer::Ready => return echo(StatusCode::OK),
            Answer::Deleted => {
                let mut response = echo(StatusCode::NO_CONTENT);
                response
                    .headers_mut()
                    .insert("x-spitzli-report", HeaderValue::from_static(ABSENT));
                return response;
            }
            Answer::Conflict => return StatusCode::CONFLICT.into_response(),
            Answer::Refused | Answer::Failed => {
                // Report the failure once; the next request starts a new attempt.
                let slot = slot.expect("a failed slot exists");
                let Run::Failed(failure) = std::mem::replace(&mut slot.run, Run::Idle) else {
                    unreachable!("decide answers Refused or Failed only for a failed run");
                };
                return refuse(failure);
            }
            Answer::Start => {}
        }

        let job = Job {
            instance: descriptor.instance.clone(),
            generation,
            request_id,
            host: descriptor.host.clone(),
            label: descriptor.label().unwrap_or_default().to_owned(),
            profile: descriptor.target.vm_profile.clone(),
            sha256: descriptor.deploy.sha256.clone().unwrap_or_default(),
            dir: self.instance_dir(&descriptor.instance),
        };
        let inputs = if kind == Kind::Apply {
            if descriptor.deploy.engine != "helm" {
                return refuse(Failure::Refused("only the helm engine is supported".into()));
            }
            if !sha256_hex(&job.sha256) {
                return refuse(Failure::Refused("plan without an artifact digest".into()));
            }
            match self.fetch(&descriptor, &job.sha256).await {
                Ok(inputs) => Some(inputs),
                Err(failure) => return refuse(failure),
            }
        } else {
            None
        };

        let record = Record {
            generation,
            kind,
            progress: match kind {
                Kind::Apply => "accepted",
                Kind::Delete => DNS_REMOVAL,
            }
            .into(),
            done: false,
            // The VM normally keeps its address across generations.
            ipv4: slots
                .get(&job.instance)
                .and_then(|slot| slot.record.ipv4.clone())
                .filter(|_| kind == Kind::Apply),
            viewer: kind == Kind::Apply && descriptor.viewer,
        };
        // Cancel and await the running attempt before any new work or answer, so
        // its steps (and their `kill_on_drop` ssh children) are gone. The old task
        // cannot block the join on `slots`: abort cancels it at that lock's await,
        // and its synchronous persists finish before the join completes, so they
        // cannot overwrite the record persisted below.
        if let Some(slot) = slots.get_mut(&job.instance)
            && let Run::Running(previous) = std::mem::replace(&mut slot.run, Run::Idle)
        {
            tracing::info!("superseding the running attempt");
            previous.abort();
            let _ = previous.await;
        }
        if let Err(failure) = self.persist(&job.instance, &record) {
            return refuse(failure);
        }
        let code = record.progress.clone();
        let runner = self.clone();
        let task = tokio::spawn(
            async move {
                let outcome = match inputs {
                    Some((values, chart)) => {
                        runner.apply_vm(&job, values, chart).await.map(|()| true)
                    }
                    None => runner.delete_vm(&job).await,
                };
                runner.finish(&job, kind, outcome).await;
            }
            .in_current_span(),
        );
        slots.insert(
            descriptor.instance,
            Slot {
                record,
                run: Run::Running(task),
            },
        );
        progress(&code)
    }

    /// Wait for a running VM with a public IPv4 address.
    async fn server(&self, job: &Job) -> Result<String, Failure> {
        let keys = ssh::ensure_keys(&job.dir, &job.instance).await?;
        let mut vm = self.providers.vm.clone();
        for _ in 0..SERVER_ROUNDS {
            let request = VmRequest {
                ssh_authorized_key: keys.authorized.clone(),
                ssh_host_private_key: keys.host_private.to_string(),
                ..job.vm()
            };
            match vm
                .ensure(rpc(&self.providers.vm_token, request).await?)
                .await
            {
                Ok(found) => {
                    let found = found.into_inner();
                    if found.state == VmState::Running as i32 && !found.public_ipv4.is_empty() {
                        return Ok(found.public_ipv4);
                    }
                }
                Err(status) => match Failure::status(&status, "VM ensure") {
                    Failure::Transient(message) => tracing::warn!(message, "VM not ready"),
                    refused => return Err(refused),
                },
            }
            tokio::time::sleep(self.poll).await;
        }
        Err(Failure::Transient("the VM did not start in time".into()))
    }

    async fn apply_vm(
        &self,
        job: &Job,
        values: BTreeMap<String, String>,
        chart: Vec<u8>,
    ) -> Result<(), Failure> {
        self.progress(job, Kind::Apply, SERVER).await?;
        let ipv4 = self.server(job).await?;

        self.progress(job, Kind::Apply, DNS).await?;
        let mut dns = self.providers.dns.clone();
        let request = AddressRequest {
            installation_id: job.instance.clone(),
            public_ipv4: ipv4.clone(),
            context: job.context(),
            host_label: job.label.clone(),
            ..Default::default()
        };
        let record = dns
            .ensure_address(rpc(&self.providers.dns_token, request).await?)
            .await
            .map_err(|status| Failure::status(&status, "DNS ensure"))?
            .into_inner();
        if record.hostname.trim_end_matches('.') != job.host {
            return Err(Failure::Refused(
                "the DNS provider suffix differs from the offering's address domain".into(),
            ));
        }

        // Ownership and address are checked again right before the remote step.
        self.progress(job, Kind::Apply, DEPLOY).await?;
        let mut vm = self.providers.vm.clone();
        let observed = vm
            .observe(rpc(&self.providers.vm_token, job.vm()).await?)
            .await
            .map_err(|status| Failure::status(&status, "VM observe"))?
            .into_inner();
        if observed.state != VmState::Running as i32 || observed.public_ipv4 != ipv4 {
            return Err(Failure::Transient(
                "the VM changed before deployment".into(),
            ));
        }
        self.update(job, Kind::Apply, |record| record.ipv4 = Some(ipv4.clone()))
            .await?;
        let target = Target {
            instance: &job.instance,
            generation: job.generation,
            host: &job.host,
            ipv4: &ipv4,
            dir: &job.dir,
            sha256: &job.sha256,
        };
        self.remote.deploy(&target, &chart, &values).await?;
        drop(values);

        self.progress(job, Kind::Apply, HEALTH).await?;
        for _ in 0..HEALTH_ROUNDS {
            if self.remote.healthy(&job.host).await {
                return Ok(());
            }
            tokio::time::sleep(self.poll).await;
        }
        Err(Failure::Transient(
            "the workload did not become healthy".into(),
        ))
    }

    /// DNS → owned unprotected server → storage. `Ok(false)` while storage
    /// is still emptying.
    async fn delete_vm(&self, job: &Job) -> Result<bool, Failure> {
        // The record already says Delete, so no tunnel opens after this; an
        // opening one finishes first.
        if self
            .tunnel_slot(&job.instance)
            .await
            .lock()
            .await
            .take()
            .is_some()
        {
            tracing::info!("viewer tunnel closed for deletion");
        }
        if let Some(viewer) = &self.viewer {
            let _ = std::fs::remove_file(viewer.socket_dir.join(format!("{}.sock", job.instance)));
        }
        self.progress(job, Kind::Delete, DNS_REMOVAL).await?;
        let mut dns = self.providers.dns.clone();
        let mut absent = false;
        for _ in 0..REMOVAL_ROUNDS {
            // Repeat until a call finds nothing left: removal verified.
            match dns
                .delete_address(rpc(&self.providers.dns_token, job.address()).await?)
                .await
            {
                Ok(removal) if !removal.get_ref().removed => {
                    absent = true;
                    break;
                }
                Ok(_) => continue,
                Err(status) => match Failure::status(&status, "DNS delete") {
                    Failure::Transient(message) => tracing::warn!(message, "DNS removal retry"),
                    refused => return Err(refused),
                },
            }
            tokio::time::sleep(self.poll).await;
        }
        if !absent {
            return Err(Failure::Transient("DNS removal not confirmed".into()));
        }

        self.progress(job, Kind::Delete, SERVER_REMOVAL).await?;
        let mut vm = self.providers.vm.clone();
        absent = false;
        for _ in 0..REMOVAL_ROUNDS {
            match vm
                .delete(rpc(&self.providers.vm_token, job.vm()).await?)
                .await
            {
                Ok(found) if found.get_ref().state == VmState::Absent as i32 => {
                    absent = true;
                    break;
                }
                Ok(_) => {}
                Err(status) => match Failure::status(&status, "VM delete") {
                    Failure::Transient(message) => tracing::warn!(message, "VM removal retry"),
                    refused => return Err(refused),
                },
            }
            tokio::time::sleep(self.poll).await;
        }
        let observed = vm
            .observe(rpc(&self.providers.vm_token, job.vm()).await?)
            .await
            .map_err(|status| Failure::status(&status, "VM observe"))?
            .into_inner();
        if !absent || observed.state != VmState::Absent as i32 {
            return Err(Failure::Transient("VM removal not confirmed".into()));
        }

        // A confirmed absent VM has neither a reader nor a Secret.
        let _ = std::fs::remove_file(self.marker(&job.instance));

        if let Some((buckets, token)) = &self.providers.bucket {
            self.progress(job, Kind::Delete, STORAGE_REMOVAL).await?;
            let mut buckets = buckets.clone();
            let request = || BucketRequest {
                installation_id: job.instance.clone(),
                context: job.context(),
                name: String::new(),
            };
            let list = |buckets: &mut BucketsClient<Channel>| {
                let mut buckets = buckets.clone();
                async move {
                    Ok::<_, Failure>(
                        buckets
                            .list_buckets(rpc(token, request()).await?)
                            .await
                            .map_err(|status| Failure::status(&status, "bucket list"))?
                            .into_inner()
                            .buckets,
                    )
                }
            };
            for bucket in list(&mut buckets).await? {
                let request = BucketRequest {
                    name: bucket.name,
                    ..request()
                };
                buckets
                    .delete_bucket(rpc(token, request).await?)
                    .await
                    .map_err(|status| Failure::status(&status, "bucket delete"))?;
            }
            // Non-empty buckets expire their objects first; ask again later.
            if !list(&mut buckets).await?.is_empty() {
                return Ok(false);
            }
        }

        if let Err(error) = std::fs::remove_dir_all(&job.dir)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %error, "could not remove the instance SSH keys");
        }
        Ok(true)
    }
}

async fn authorized(token_file: &Path, headers: &HeaderMap) -> bool {
    let Ok(token) = crate::secret(token_file).await else {
        tracing::error!("bearer token file unavailable");
        return false;
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes)
        .unwrap_or_default();
    // Compare digests so the comparison time does not depend on the token.
    let digest = |bytes: &[u8]| ring::digest::digest(&ring::digest::SHA256, bytes);
    digest(presented).as_ref() == digest(format!("Bearer {token}").as_bytes()).as_ref()
}

/// Body of `PUT /v2/instances/<id>/viewer`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewerOpen {
    /// Environment of the viewer (reader password, proxy secret, ...).
    secrets: BTreeMap<String, String>,
}

impl<R: Remote> Runner<R> {
    /// Address of a finished deployment that Core allowed a viewer for.
    async fn deployed(&self, instance: &str) -> Option<(i64, String, bool)> {
        let slots = self.slots.lock().await;
        let record = &slots.get(instance)?.record;
        if record.kind != Kind::Apply || !record.done {
            return None;
        }
        Some((record.generation, record.ipv4.clone()?, record.viewer))
    }

    async fn tunnel_slot(&self, instance: &str) -> TunnelSlot {
        self.tunnels
            .lock()
            .await
            .entry(instance.to_owned())
            .or_default()
            .clone()
    }

    async fn viewer_request(
        &self,
        instance: &str,
        headers: &HeaderMap,
    ) -> Result<&Viewer, StatusCode> {
        let viewer = self.viewer.as_ref().ok_or(StatusCode::NOT_FOUND)?;
        if !authorized(&viewer.token_file, headers).await {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !decimal_id(instance) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(viewer)
    }

    fn marker(&self, instance: &str) -> PathBuf {
        self.instance_dir(instance).join("viewer-pending")
    }

    fn pending(&self, instance: &str) -> bool {
        self.marker(instance).try_exists().unwrap_or(true)
    }

    fn mark(&self, instance: &str) -> bool {
        if let Err(error) = write_atomic(&self.marker(instance), b"cleanup required") {
            tracing::error!(instance, %error, "cannot record viewer cleanup");
            return false;
        }
        true
    }

    async fn stop_viewer(
        &self,
        viewer: &Viewer,
        instance: &str,
        generation: i64,
        ipv4: &str,
    ) -> bool {
        let dir = self.instance_dir(instance);
        let target = Target {
            instance,
            generation,
            host: "",
            ipv4,
            dir: &dir,
            sha256: "",
        };
        if let Err(failure) = self.remote.viewer(&target, &viewer.deployment, None).await {
            tracing::warn!(
                instance,
                ?failure,
                "viewer cleanup unconfirmed, retry pending"
            );
            return false;
        }
        match std::fs::remove_file(self.marker(instance)) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => {
                tracing::warn!(instance, %error, "viewer cleanup marker retained");
                false
            }
        }
    }

    async fn open_viewer(&self, instance: String, headers: HeaderMap, body: Bytes) -> Response {
        let viewer = match self.viewer_request(&instance, &headers).await {
            Ok(viewer) => viewer,
            Err(status) => return status.into_response(),
        };
        let Ok(ViewerOpen { mut secrets }) = serde_json::from_slice(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if !viewer_secrets_valid(&secrets) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let span = tracing::info_span!("viewer_open", instance);
        async {
            // The instance's lock: a deletion or close waits for this open.
            let slot = self.tunnel_slot(&instance).await;
            let mut tunnel = slot.lock().await;
            let Some((generation, ipv4, allowed)) = self.deployed(&instance).await else {
                return StatusCode::CONFLICT.into_response();
            };
            if !allowed {
                tracing::warn!("viewer refused: Core did not allow it for this instance");
                return StatusCode::FORBIDDEN.into_response();
            }
            let digest: [u8; 32] = ring::digest::digest(
                &ring::digest::SHA256,
                &serde_json::to_vec(&secrets).unwrap_or_default(),
            )
            .as_ref()
            .try_into()
            .expect("SHA-256 has 32 bytes");
            let socket = viewer.socket_dir.join(format!("{instance}.sock"));
            // A live tunnel with the same Secret: only renew its idle timer.
            if let Some(open) = tunnel.as_mut()
                && open.secrets == digest
                && matches!(open.child.try_wait(), Ok(None))
            {
                open.renewed = Instant::now();
                return axum::Json(serde_json::json!({ "socket": socket })).into_response();
            }
            if tunnel.is_none()
                && self.pending(&instance)
                && !self.stop_viewer(viewer, &instance, generation, &ipv4).await
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            if !self.mark(&instance) {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            *tunnel = None;
            let dir = self.instance_dir(&instance);
            let target = Target {
                instance: &instance,
                generation,
                host: "",
                ipv4: &ipv4,
                dir: &dir,
                sha256: "",
            };
            secrets.insert("PGOPTIONS".into(), VIEWER_PGOPTIONS.into());
            // Writes the Secret and restarts the viewer, so a changed key
            // takes effect.
            let started = self
                .remote
                .viewer(&target, &viewer.deployment, Some(&secrets))
                .await;
            drop(secrets);
            if let Err(failure) = started {
                tracing::warn!(failure = ?failure, "viewer could not start");
                self.stop_viewer(viewer, &instance, generation, &ipv4).await;
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            // socket_dir belongs to the runner (0750), so nobody else can
            // place a socket here between the removal and ssh's bind.
            let _ = std::fs::remove_file(&socket);
            let mut child = match self.remote.tunnel(&target, &socket, viewer.upstream) {
                Ok(child) => child,
                Err(failure) => {
                    tracing::warn!(failure = ?failure, "viewer tunnel could not start");
                    self.stop_viewer(viewer, &instance, generation, &ipv4).await;
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            };
            // ssh binds the socket once the connection is up.
            let mut bound = false;
            for _ in 0..150 {
                if socket.exists() {
                    bound = true;
                    break;
                }
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !bound {
                drop(child);
                tracing::warn!("viewer tunnel did not bind its socket");
                self.stop_viewer(viewer, &instance, generation, &ipv4).await;
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            *tunnel = Some(Tunnel {
                child,
                renewed: Instant::now(),
                secrets: digest,
            });
            tracing::info!("viewer tunnel opened");
            axum::Json(serde_json::json!({ "socket": socket })).into_response()
        }
        .instrument(span)
        .await
    }

    async fn close_viewer(&self, instance: String, headers: HeaderMap) -> Response {
        if let Err(status) = self.viewer_request(&instance, &headers).await {
            return status.into_response();
        }
        let span = tracing::info_span!("viewer_close", instance);
        async {
            if self.close(&instance).await {
                StatusCode::NO_CONTENT.into_response()
            } else {
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        }
        .instrument(span)
        .await
    }

    /// Close the instance's tunnel and stop its viewer; false if the viewer
    /// could not be stopped.
    async fn close(&self, instance: &str) -> bool {
        let Some(viewer) = &self.viewer else {
            return true;
        };
        let slot = self.tunnel_slot(instance).await;
        let mut tunnel = slot.lock().await;
        self.close_locked(viewer, instance, &mut tunnel).await
    }

    async fn close_locked(
        &self,
        viewer: &Viewer,
        instance: &str,
        tunnel: &mut Option<Tunnel>,
    ) -> bool {
        if tunnel.take().is_some() {
            tracing::info!(instance, "viewer tunnel closed");
        }
        let _ = std::fs::remove_file(viewer.socket_dir.join(format!("{instance}.sock")));
        let Some((generation, ipv4, _)) = self.deployed(instance).await else {
            // A concurrent apply may temporarily hide the deployment.
            return !self.pending(instance);
        };
        if !self.pending(instance) && !self.mark(instance) {
            return false;
        }
        self.stop_viewer(viewer, instance, generation, &ipv4).await
    }

    /// Close tunnels no `PUT` renewed for `viewer.idle_seconds`, also when the
    /// proxy is gone.
    pub async fn reap_viewers(&self) {
        let Some(viewer) = &self.viewer else {
            return;
        };
        let idle = Duration::from_secs(viewer.idle_seconds);
        let slots: Vec<(String, TunnelSlot)> = self
            .tunnels
            .lock()
            .await
            .iter()
            .map(|(instance, slot)| (instance.clone(), slot.clone()))
            .collect();
        for (instance, slot) in slots {
            let Ok(mut tunnel) = slot.try_lock() else {
                continue;
            };
            let stale = match tunnel.as_mut() {
                Some(open) => {
                    open.renewed.elapsed() >= idle || !matches!(open.child.try_wait(), Ok(None))
                }
                None => self.pending(&instance),
            };
            if stale {
                let span = tracing::info_span!("viewer_reap", instance);
                self.close_locked(viewer, &instance, &mut tunnel)
                    .instrument(span)
                    .await;
            }
        }
        self.tunnels.lock().await.retain(|instance, slot| {
            Arc::strong_count(slot) > 1
                || self.pending(instance)
                || slot.try_lock().map_or(true, |tunnel| tunnel.is_some())
        });
    }
}

async fn open_viewer<R: Remote>(
    State(runner): State<Arc<Runner<R>>>,
    UrlPath(instance): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    runner.open_viewer(instance, headers, body).await
}

async fn close_viewer<R: Remote>(
    State(runner): State<Arc<Runner<R>>>,
    UrlPath(instance): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    runner.close_viewer(instance, headers).await
}

async fn apply<R: Remote>(
    State(runner): State<Arc<Runner<R>>>,
    UrlPath(instance): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    runner.handle(Kind::Apply, instance, headers, body).await
}

async fn delete<R: Remote>(
    State(runner): State<Arc<Runner<R>>>,
    UrlPath(instance): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    runner.handle(Kind::Delete, instance, headers, body).await
}

/// Serve until `shutdown` resolves.
pub async fn serve<R: Remote>(
    settings: &Settings,
    runner: Arc<Runner<R>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(settings.listen).await?;
    tracing::info!(address = %listener.local_addr()?, "dedicated-vm runner ready");
    let reaper = runner.clone();
    let reaping = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            reaper.reap_viewers().await;
        }
    });
    let served = axum::serve(listener, runner.router())
        .with_graceful_shutdown(shutdown)
        .await;
    reaping.abort();
    served?;
    Ok(())
}
