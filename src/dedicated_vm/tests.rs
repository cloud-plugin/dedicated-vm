//! Protocol state machine, and the runner against in-process fake providers,
//! a fake Core values endpoint and a fake remote.
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::{Path as UrlPath, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};
use tonic::{Request, Response, Status};
use wire::{
    bucket::{
        Bucket, BucketList, BucketRequest, CorsRequest, Credential, CredentialRemoval,
        CredentialRequest, InspectRequest as BucketInspect, InspectResponse as BucketInspected,
        LifecycleRequest,
        buckets_server::{Buckets, BucketsServer},
    },
    dns::{
        AddressRecord, AddressRef, AddressRemoval, AddressRequest, InspectRequest as DnsInspect,
        InspectResponse as DnsInspected, Record as DnsRecord, RecordList, RecordRequest, Tunnel,
        TunnelRemoval, TunnelRequest,
        dns_server::{Dns, DnsServer},
    },
    vm::{
        BackupsRequest, Catalog, CatalogRequest, FirewallObservation, FirewallRequest,
        InspectRequest as VmInspect, InspectResponse as VmInspected, Metrics, MetricsRequest,
        PowerRequest, ProtectionRequest, ResizeRequest, Snapshot, SnapshotList, SnapshotRequest,
        VmObservation, VmRequest, VmState, Volume, VolumeList, VolumeRequest,
        virtual_machines_server::{VirtualMachines, VirtualMachinesServer},
    },
};

use super::*;

const INSTANCE: &str = "7000000000000001";
const HOST: &str = "acme-prod.apps.example.invalid";
const IPV4: &str = "203.0.113.10";
const RUNNER_TOKEN: &str = "runner-token-0123456789abcdef0123456789abcdef";
const CHART: &[u8] = b"fixture chart bytes";

// ---------------------------------------------------------------- state machine

fn slot(generation: i64, kind: Kind, done: bool, run: Run) -> Slot {
    Slot {
        record: Record {
            generation,
            kind,
            progress: "deploy".into(),
            done,
        },
        run,
    }
}

#[tokio::test]
async fn decide_follows_generations_and_kinds() {
    let now = Instant::now();
    let running = || Run::Running(tokio::spawn(async {}));
    use Answer::*;
    use Kind::*;
    assert_eq!(decide(None, Apply, 1, now), Start);
    // Repeated request for the same generation: progress, then the echo.
    assert_eq!(
        decide(Some(&slot(1, Apply, false, running())), Apply, 1, now),
        Progress("deploy".into())
    );
    assert_eq!(
        decide(Some(&slot(1, Apply, true, Run::Idle)), Apply, 1, now),
        Ready
    );
    assert_eq!(
        decide(Some(&slot(2, Delete, true, Run::Idle)), Delete, 2, now),
        Deleted
    );
    // A newer generation supersedes; an older one conflicts.
    assert_eq!(
        decide(Some(&slot(1, Apply, false, running())), Apply, 2, now),
        Start
    );
    assert_eq!(
        decide(Some(&slot(2, Apply, true, Run::Idle)), Apply, 1, now),
        Conflict
    );
    // Deletion supersedes an apply; an apply never follows a deletion.
    assert_eq!(
        decide(Some(&slot(1, Apply, false, running())), Delete, 2, now),
        Start
    );
    assert_eq!(
        decide(Some(&slot(2, Delete, false, running())), Apply, 3, now),
        Conflict
    );
    // Restart or reported failure: a new attempt; failures are reported first.
    assert_eq!(
        decide(Some(&slot(1, Apply, false, Run::Idle)), Apply, 1, now),
        Start
    );
    let refused = Run::Failed(Failure::Refused("x".into()));
    assert_eq!(
        decide(Some(&slot(1, Delete, false, refused)), Delete, 1, now),
        Refused
    );
    let failed = Run::Failed(Failure::Transient("x".into()));
    assert_eq!(
        decide(Some(&slot(1, Apply, false, failed)), Apply, 1, now),
        Failed
    );
    // Pending storage removal waits before the next pass.
    let later = Run::Wait(now + Duration::from_secs(60));
    assert_eq!(
        decide(Some(&slot(1, Delete, false, later)), Delete, 1, now),
        Progress("deploy".into())
    );
    let due = Run::Wait(now);
    assert_eq!(
        decide(Some(&slot(1, Delete, false, due)), Delete, 1, now),
        Start
    );
}

#[test]
fn provider_refusals_pause_and_outages_retry() {
    for code in [
        tonic::Code::FailedPrecondition,
        tonic::Code::PermissionDenied,
        tonic::Code::InvalidArgument,
    ] {
        assert!(matches!(
            Failure::status(&Status::new(code, "no"), "VM delete"),
            Failure::Refused(_)
        ));
    }
    for code in [
        tonic::Code::Unavailable,
        tonic::Code::DeadlineExceeded,
        tonic::Code::Cancelled,
    ] {
        assert!(matches!(
            Failure::status(&Status::new(code, "later"), "VM delete"),
            Failure::Transient(_)
        ));
    }
}

#[test]
fn host_label_must_sit_directly_below_the_address_domain() {
    let descriptor = |host: &str| Descriptor {
        instance: INSTANCE.into(),
        generation: 1,
        host: host.into(),
        job: "9".into(),
        deploy: Deploy {
            engine: "helm".into(),
            sha256: None,
        },
        target: TargetSpec {
            vm_profile: "small".into(),
            address_domain: "apps.example.invalid".into(),
        },
        values_url: None,
        values_token: None,
    };
    assert!(descriptor(HOST).valid(INSTANCE));
    assert!(!descriptor(HOST).valid("7000000000000002"));
    assert!(!descriptor("a.acme.apps.example.invalid").valid(INSTANCE));
    assert!(!descriptor("acmeapps.example.invalid").valid(INSTANCE));
    assert!(!descriptor("acme.other.invalid").valid(INSTANCE));
}

// ---------------------------------------------------------------- fakes

#[derive(Default)]
struct World {
    log: Vec<&'static str>,
    vm: bool,
    vm_polls: u32,
    dns: bool,
    buckets: Vec<String>,
    refuse_vm_delete: bool,
    authorized_key: String,
    host_key: String,
}

type Shared = Arc<Mutex<World>>;

fn unused<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented("not used by the runner"))
}

#[derive(Clone)]
struct FakeVm(Shared);

impl FakeVm {
    fn observation(world: &World) -> VmObservation {
        if !world.vm {
            return VmObservation {
                state: VmState::Absent as i32,
                ..Default::default()
            };
        }
        let running = world.vm_polls > 1;
        VmObservation {
            state: if running {
                VmState::Running
            } else {
                VmState::Provisioning
            } as i32,
            external_id: "42".into(),
            public_ipv4: if running { IPV4.into() } else { String::new() },
            ..Default::default()
        }
    }
}

#[tonic::async_trait]
impl VirtualMachines for FakeVm {
    async fn inspect(&self, _: Request<VmInspect>) -> Result<Response<VmInspected>, Status> {
        unused()
    }
    async fn observe(&self, _: Request<VmRequest>) -> Result<Response<VmObservation>, Status> {
        let mut world = self.0.lock().unwrap();
        world.log.push("vm.observe");
        Ok(Response::new(Self::observation(&world)))
    }
    async fn ensure(&self, request: Request<VmRequest>) -> Result<Response<VmObservation>, Status> {
        let request = request.into_inner();
        assert_eq!(request.installation_id, INSTANCE);
        assert_eq!(request.profile, "small");
        assert_eq!(request.host_label, "acme-prod");
        assert_eq!(request.context.unwrap().request_id.len(), 32);
        let mut world = self.0.lock().unwrap();
        world.log.push("vm.ensure");
        world.vm = true;
        world.vm_polls += 1;
        world.authorized_key = request.ssh_authorized_key;
        world.host_key = request.ssh_host_private_key;
        Ok(Response::new(Self::observation(&world)))
    }
    async fn delete(&self, _: Request<VmRequest>) -> Result<Response<VmObservation>, Status> {
        let mut world = self.0.lock().unwrap();
        world.log.push("vm.delete");
        if world.refuse_vm_delete {
            return Err(Status::failed_precondition(
                "Hetzner server is delete-protected",
            ));
        }
        world.vm = false;
        Ok(Response::new(Self::observation(&world)))
    }
    async fn power(&self, _: Request<PowerRequest>) -> Result<Response<VmObservation>, Status> {
        unused()
    }
    async fn resize(&self, _: Request<ResizeRequest>) -> Result<Response<VmObservation>, Status> {
        unused()
    }
    async fn set_protection(
        &self,
        _: Request<ProtectionRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        unused()
    }
    async fn set_backups(
        &self,
        _: Request<BackupsRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        unused()
    }
    async fn create_snapshot(
        &self,
        _: Request<SnapshotRequest>,
    ) -> Result<Response<Snapshot>, Status> {
        unused()
    }
    async fn list_snapshots(
        &self,
        _: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotList>, Status> {
        unused()
    }
    async fn delete_snapshot(
        &self,
        _: Request<SnapshotRequest>,
    ) -> Result<Response<SnapshotList>, Status> {
        unused()
    }
    async fn restore_snapshot(
        &self,
        _: Request<SnapshotRequest>,
    ) -> Result<Response<VmObservation>, Status> {
        unused()
    }
    async fn ensure_volume(&self, _: Request<VolumeRequest>) -> Result<Response<Volume>, Status> {
        unused()
    }
    async fn list_volumes(
        &self,
        _: Request<VolumeRequest>,
    ) -> Result<Response<VolumeList>, Status> {
        unused()
    }
    async fn delete_volume(
        &self,
        _: Request<VolumeRequest>,
    ) -> Result<Response<VolumeList>, Status> {
        unused()
    }
    async fn set_firewall(
        &self,
        _: Request<FirewallRequest>,
    ) -> Result<Response<FirewallObservation>, Status> {
        unused()
    }
    async fn read_metrics(&self, _: Request<MetricsRequest>) -> Result<Response<Metrics>, Status> {
        unused()
    }
    async fn list_profiles(&self, _: Request<CatalogRequest>) -> Result<Response<Catalog>, Status> {
        unused()
    }
}

#[derive(Clone)]
struct FakeDns(Shared);

#[tonic::async_trait]
impl Dns for FakeDns {
    async fn inspect(&self, _: Request<DnsInspect>) -> Result<Response<DnsInspected>, Status> {
        unused()
    }
    async fn ensure_address(
        &self,
        request: Request<AddressRequest>,
    ) -> Result<Response<AddressRecord>, Status> {
        let request = request.into_inner();
        assert_eq!(request.public_ipv4, IPV4);
        let mut world = self.0.lock().unwrap();
        world.log.push("dns.ensure");
        world.dns = true;
        Ok(Response::new(AddressRecord {
            hostname: format!("{}.apps.example.invalid", request.host_label),
            public_ipv4: request.public_ipv4,
            ..Default::default()
        }))
    }
    async fn delete_address(
        &self,
        request: Request<AddressRef>,
    ) -> Result<Response<AddressRemoval>, Status> {
        assert_eq!(request.get_ref().host_label, "acme-prod");
        let mut world = self.0.lock().unwrap();
        world.log.push("dns.delete");
        let removed = std::mem::take(&mut world.dns);
        Ok(Response::new(AddressRemoval { removed }))
    }
    async fn ensure_record(
        &self,
        _: Request<RecordRequest>,
    ) -> Result<Response<DnsRecord>, Status> {
        unused()
    }
    async fn list_records(&self, _: Request<AddressRef>) -> Result<Response<RecordList>, Status> {
        unused()
    }
    async fn delete_record(
        &self,
        _: Request<RecordRequest>,
    ) -> Result<Response<RecordList>, Status> {
        unused()
    }
    async fn ensure_tunnel(&self, _: Request<TunnelRequest>) -> Result<Response<Tunnel>, Status> {
        unused()
    }
    async fn delete_tunnel(
        &self,
        _: Request<TunnelRequest>,
    ) -> Result<Response<TunnelRemoval>, Status> {
        unused()
    }
}

#[derive(Clone)]
struct FakeBuckets(Shared);

impl FakeBuckets {
    fn list(world: &World) -> BucketList {
        BucketList {
            buckets: world
                .buckets
                .iter()
                .map(|name| Bucket {
                    bucket: format!("spitzli-{INSTANCE}-{name}"),
                    name: name.clone(),
                    ..Default::default()
                })
                .collect(),
        }
    }
}

#[tonic::async_trait]
impl Buckets for FakeBuckets {
    async fn inspect(
        &self,
        _: Request<BucketInspect>,
    ) -> Result<Response<BucketInspected>, Status> {
        unused()
    }
    async fn ensure_bucket(&self, _: Request<BucketRequest>) -> Result<Response<Bucket>, Status> {
        unused()
    }
    async fn list_buckets(
        &self,
        _: Request<BucketRequest>,
    ) -> Result<Response<BucketList>, Status> {
        let mut world = self.0.lock().unwrap();
        world.log.push("bucket.list");
        Ok(Response::new(Self::list(&world)))
    }
    async fn delete_bucket(
        &self,
        request: Request<BucketRequest>,
    ) -> Result<Response<BucketList>, Status> {
        let mut world = self.0.lock().unwrap();
        world.log.push("bucket.delete");
        world.buckets.retain(|name| *name != request.get_ref().name);
        Ok(Response::new(Self::list(&world)))
    }
    async fn create_credential(
        &self,
        _: Request<CredentialRequest>,
    ) -> Result<Response<Credential>, Status> {
        unused()
    }
    async fn revoke_credential(
        &self,
        _: Request<CredentialRequest>,
    ) -> Result<Response<CredentialRemoval>, Status> {
        unused()
    }
    async fn set_cors(&self, _: Request<CorsRequest>) -> Result<Response<Bucket>, Status> {
        unused()
    }
    async fn set_lifecycle(
        &self,
        _: Request<LifecycleRequest>,
    ) -> Result<Response<Bucket>, Status> {
        unused()
    }
}

/// Token -> job and the values it may still deliver.
type Tokens = HashMap<String, (String, Option<BTreeMap<String, String>>)>;

/// Core's loopback values listener: one-time values, artifact with the same token.
#[derive(Clone, Default)]
struct FakeCore {
    tokens: Arc<Mutex<Tokens>>,
    values_fetched: Arc<AtomicUsize>,
}

impl FakeCore {
    fn mint(&self, job: &str, values: &BTreeMap<String, String>) -> String {
        let token = hex::encode(rand_bytes());
        self.tokens
            .lock()
            .unwrap()
            .insert(token.clone(), (job.into(), Some(values.clone())));
        token
    }

    fn claim(&self, job: &str, headers: &HeaderMap) -> Option<String> {
        let token = headers
            .get("authorization")?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")?
            .to_owned();
        let tokens = self.tokens.lock().unwrap();
        (tokens.get(&token)?.0 == job).then_some(token)
    }
}

fn rand_bytes() -> [u8; 32] {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).unwrap();
    bytes
}

async fn values(
    State(core): State<FakeCore>,
    UrlPath(job): UrlPath<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    let Some(token) = core.claim(&job, &headers) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let taken = core
        .tokens
        .lock()
        .unwrap()
        .get_mut(&token)
        .unwrap()
        .1
        .take();
    match taken {
        Some(values) => {
            core.values_fetched.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({ "values": values })).into_response()
        }
        None => StatusCode::GONE.into_response(),
    }
}

async fn artifact(
    State(core): State<FakeCore>,
    UrlPath(job): UrlPath<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    match core.claim(&job, &headers) {
        Some(_) => CHART.into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

type Deployed = (String, i64, String, BTreeMap<String, String>);

#[derive(Clone, Default)]
struct FakeRemote {
    deploys: Arc<Mutex<Vec<Deployed>>>,
    hold: Arc<AtomicBool>,
    fail_once: Arc<AtomicBool>,
    /// Deploy futures not yet dropped.
    live: Arc<AtomicUsize>,
}

/// Counts a live deploy future; its slow drop exposes a join that is not awaited.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(50));
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Remote for FakeRemote {
    async fn deploy(
        &self,
        target: &Target<'_>,
        chart: &[u8],
        env: &BTreeMap<String, String>,
    ) -> Result<(), Failure> {
        assert_eq!(chart, CHART);
        assert!(target.dir.join("known_hosts").exists());
        self.live.fetch_add(1, Ordering::SeqCst);
        let _live = Live(self.live.clone());
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if self.fail_once.swap(false, Ordering::SeqCst) {
            return Err(Failure::Transient("helm failed".into()));
        }
        self.deploys.lock().unwrap().push((
            target.ipv4.into(),
            target.generation,
            target.sha256.into(),
            env.clone(),
        ));
        Ok(())
    }

    async fn healthy(&self, host: &str) -> bool {
        host == HOST
    }
}

// ---------------------------------------------------------------- harness

struct Harness {
    world: Shared,
    core: FakeCore,
    core_origin: String,
    remote: FakeRemote,
    settings: Settings,
    origin: String,
    client: reqwest::Client,
    _stops: Vec<Box<dyn std::any::Any + Send>>,
}

fn temp_dir(name: &str) -> PathBuf {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dvm-{name}-{}-{epoch}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn values_for(generation: i64) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("ENTRA_TENANT_ID".into(), format!("tenant-{generation}")),
        (
            "BREAKGLASS_PASSWORD_HASH".into(),
            "$2b$12$fixturehashvaluefixturehashvaluefixtureha".into(),
        ),
    ])
}

impl Harness {
    async fn start(name: &str) -> Self {
        let world = Shared::default();
        world.lock().unwrap().buckets = vec!["data".into()];
        let secrets = temp_dir(&format!("{name}-secrets"));
        std::fs::write(secrets.join("runner"), RUNNER_TOKEN).unwrap();
        std::fs::write(secrets.join("rpc"), crate::tests::RPC_TOKEN).unwrap();
        let mut stops: Vec<Box<dyn std::any::Any + Send>> = Vec::new();
        let mut endpoint = async |register: Box<
            dyn FnOnce(plugin_server::PluginServer) -> plugin_server::PluginServer,
        >| {
            let (_, origin, stop) = crate::tests::native(register).await;
            stops.push(Box::new(stop));
            Endpoint {
                endpoint: origin.parse().unwrap(),
                rpc_token_file: secrets.join("rpc"),
            }
        };
        let vm = FakeVm(world.clone());
        let dns = FakeDns(world.clone());
        let buckets = FakeBuckets(world.clone());
        let vm = endpoint(Box::new(move |s| {
            s.add_service(VirtualMachinesServer::new(vm))
        }))
        .await;
        let dns = endpoint(Box::new(move |s| s.add_service(DnsServer::new(dns)))).await;
        let bucket = endpoint(Box::new(move |s| {
            s.add_service(BucketsServer::new(buckets))
        }))
        .await;

        let core = FakeCore::default();
        let (core_origin, core_task) = crate::tests::serve(
            Router::new()
                .route("/v2/jobs/{job}/values", get(values))
                .route("/v2/jobs/{job}/artifact", get(artifact))
                .with_state(core.clone()),
        )
        .await;
        stops.push(Box::new(AbortOnDrop(core_task)));
        let settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: secrets.join("runner"),
            state_dir: temp_dir(&format!("{name}-state")),
            vm,
            dns,
            bucket: Some(bucket),
            bootstrap: ssh::Bootstrap {
                k3s_channel: "v1.35".into(),
                helm_version: "v3.19.0".into(),
                helm_sha256: "a".repeat(64),
            },
            env_files: BTreeMap::new(),
            health_path: "/healthz".into(),
        };
        let mut harness = Self {
            world,
            core,
            core_origin: core_origin.as_str().trim_end_matches('/').into(),
            remote: FakeRemote::default(),
            settings,
            origin: String::new(),
            client: reqwest::Client::new(),
            _stops: stops,
        };
        harness.restart().await;
        harness
    }

    /// A new runner process on the same state directory.
    async fn restart(&mut self) {
        let mut runner = Runner::open(&self.settings, self.remote.clone())
            .await
            .unwrap();
        runner.poll = Duration::from_millis(5);
        let (origin, task) = crate::tests::serve(Arc::new(runner).router()).await;
        self._stops.push(Box::new(AbortOnDrop(task)));
        self.origin = origin.as_str().trim_end_matches('/').into();
    }

    /// One Core request; applies carry a freshly minted values token.
    async fn send(&self, kind: Kind, generation: i64) -> reqwest::Response {
        self.send_with(kind, generation, "helm", RUNNER_TOKEN).await
    }

    async fn send_with(
        &self,
        kind: Kind,
        generation: i64,
        engine: &str,
        token: &str,
    ) -> reqwest::Response {
        let job = format!("900000000000000{generation}");
        let sha256 = hex::encode(ring::digest::digest(&ring::digest::SHA256, CHART));
        let mut body = json!({
            "instance": INSTANCE, "organization": "6000000000000001", "offering": "spitzli-app",
            "revision": 1, "generation": generation, "slug": "acme-prod", "host": HOST,
            "deploy": { "engine": engine, "plan": "a".repeat(64), "sha256": sha256 },
            "target": { "vm_profile": "small", "address_domain": "apps.example.invalid" },
            "tools": [], "job": job,
        });
        let method = match kind {
            Kind::Apply => {
                body["values_url"] = format!("{}/v2/jobs/{job}/values", self.core_origin).into();
                body["values_token"] = self.core.mint(&job, &values_for(generation)).into();
                reqwest::Method::PUT
            }
            Kind::Delete => reqwest::Method::DELETE,
        };
        self.client
            .request(method, format!("{}/v2/instances/{INSTANCE}", self.origin))
            .bearer_auth(token)
            .header("x-request-id", "0123456789abcdef0123456789abcdef")
            .header("idempotency-key", format!("{INSTANCE}-{generation}"))
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// Repeat like Core until the runner stops answering 202; returns the
    /// final response and every progress code seen.
    async fn settle(&self, kind: Kind, generation: i64) -> (reqwest::Response, Vec<String>) {
        let mut seen = Vec::new();
        for _ in 0..2000 {
            let response = self.send(kind, generation).await;
            if response.status() != StatusCode::ACCEPTED {
                return (response, seen);
            }
            let body: Value = response.json().await.unwrap();
            let code = body["progress"].as_str().unwrap().to_owned();
            if seen.last() != Some(&code) {
                seen.push(code);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the runner never finished: {seen:?}");
    }

    fn record(&self) -> Value {
        serde_json::from_slice(
            &std::fs::read(self.settings.state_dir.join(format!("{INSTANCE}.json"))).unwrap(),
        )
        .unwrap()
    }

    fn log(&self) -> Vec<&'static str> {
        self.world.lock().unwrap().log.clone()
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn header<'a>(response: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    response.headers().get(name).and_then(|v| v.to_str().ok())
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if path.is_file() {
            found.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    found
}

// ---------------------------------------------------------------- flows

#[tokio::test]
async fn applies_reconciles_and_deletes_in_order() {
    let mut h = Harness::start("flow").await;

    // Generation 1: values fetched once during the first PUT, then progress until ready.
    let first = h.send(Kind::Apply, 1).await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    assert_eq!(
        first.json::<Value>().await.unwrap(),
        json!({"progress": "accepted"})
    );
    let (ready, seen) = h.settle(Kind::Apply, 1).await;
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(header(&ready, "x-spitzli-generation"), Some("1"));
    for code in &seen {
        assert!(["accepted", "server", "dns", "deploy", "health"].contains(&code.as_str()));
    }
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.log(),
        ["vm.ensure", "vm.ensure", "dns.ensure", "vm.observe"]
    );
    {
        let deploys = h.remote.deploys.lock().unwrap();
        let (ipv4, generation, sha256, env) = &deploys[0];
        assert_eq!((ipv4.as_str(), *generation), (IPV4, 1));
        assert_eq!(sha256.len(), 64);
        assert_eq!(env, &values_for(1));
    }

    // Per-VM client key and pinned host key went to the VM provider.
    let dir = h.settings.state_dir.join(INSTANCE);
    {
        let world = h.world.lock().unwrap();
        assert_eq!(
            world.authorized_key,
            std::fs::read_to_string(dir.join("client.pub"))
                .unwrap()
                .trim()
        );
        assert_eq!(
            world.host_key,
            std::fs::read_to_string(dir.join("host")).unwrap()
        );
    }
    let pinned = std::fs::read_to_string(dir.join("known_hosts")).unwrap();
    assert!(pinned.starts_with(&format!("spitzli-{INSTANCE} ssh-ed25519 ")));
    assert_eq!(
        h.record(),
        json!({"generation": 1, "kind": "apply", "progress": "health", "done": true})
    );

    // A lost acknowledgement replays the echo without new work.
    let again = h.send(Kind::Apply, 1).await;
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(header(&again, "x-spitzli-generation"), Some("1"));
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 1);

    // Generation 2: new values, rolled out to the same VM.
    let (ready, _) = h.settle(Kind::Apply, 2).await;
    assert_eq!(header(&ready, "x-spitzli-generation"), Some("2"));
    assert_eq!(h.remote.deploys.lock().unwrap()[1].3, values_for(2));
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 2);

    // Stale generations conflict; bad credentials and keys are refused.
    assert_eq!(h.send(Kind::Apply, 1).await.status(), StatusCode::CONFLICT);
    assert_eq!(
        h.send_with(
            Kind::Apply,
            2,
            "helm",
            "wrong-token-0123456789abcdef0123456789"
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let bad_key = h
        .client
        .put(format!("{}/v2/instances/{INSTANCE}", h.origin))
        .bearer_auth(RUNNER_TOKEN)
        .header("x-request-id", "0123456789abcdef0123456789abcdef")
        .header("idempotency-key", format!("{INSTANCE}-1"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_key.status(), StatusCode::BAD_REQUEST);

    // No value reached the state directory.
    for (path, bytes) in files(&h.settings.state_dir) {
        let text = String::from_utf8_lossy(&bytes);
        for generation in [1, 2] {
            for value in values_for(generation).values() {
                assert!(
                    !text.contains(value.as_str()),
                    "value in {}",
                    path.display()
                );
            }
        }
    }

    // Deletion: DNS removed and verified, then the VM, then storage; 204 with the report.
    h.world.lock().unwrap().log.clear();
    let (deleted, seen) = h.settle(Kind::Delete, 3).await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_eq!(header(&deleted, "x-spitzli-generation"), Some("3"));
    assert_eq!(header(&deleted, "x-spitzli-report"), Some(ABSENT));
    for code in &seen {
        assert!(["dns_removal", "server_removal", "storage_removal"].contains(&code.as_str()));
    }
    assert_eq!(
        h.log(),
        [
            "dns.delete",
            "dns.delete",
            "vm.delete",
            "vm.observe",
            "bucket.list",
            "bucket.delete",
            "bucket.list"
        ]
    );
    assert!(!dir.exists(), "per-VM keys are removed with the VM");
    assert_eq!(h.send(Kind::Apply, 4).await.status(), StatusCode::CONFLICT);

    // A restarted runner still confirms the finished deletion.
    h.restart().await;
    let replay = h.send(Kind::Delete, 3).await;
    assert_eq!(replay.status(), StatusCode::NO_CONTENT);
    assert_eq!(header(&replay, "x-spitzli-report"), Some(ABSENT));
}

#[tokio::test]
async fn refused_deletion_stays_open_until_the_provider_allows_it() {
    let h = Harness::start("refuse").await;
    h.world.lock().unwrap().vm = true;
    h.world.lock().unwrap().vm_polls = 2;
    h.world.lock().unwrap().refuse_vm_delete = true;

    let (refused, _) = h.settle(Kind::Delete, 1).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(h.log(), ["dns.delete", "vm.delete"]);
    assert!(!h.log().contains(&"bucket.delete"));
    assert_eq!(
        h.record(),
        json!({"generation": 1, "kind": "delete", "progress": "server_removal", "done": false})
    );

    // Core asks again later: a new attempt, and success once the provider agrees.
    h.world.lock().unwrap().refuse_vm_delete = false;
    let (deleted, _) = h.settle(Kind::Delete, 1).await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_eq!(header(&deleted, "x-spitzli-report"), Some(ABSENT));
    assert!(h.world.lock().unwrap().buckets.is_empty());
}

/// Start generation 1 and wait until its deploy is held in flight.
async fn held_deploy(name: &str) -> Harness {
    let h = Harness::start(name).await;
    h.remote.hold.store(true, Ordering::SeqCst);
    assert_eq!(h.send(Kind::Apply, 1).await.status(), StatusCode::ACCEPTED);
    for _ in 0..1000 {
        if h.remote.live.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(h.record()["progress"], "deploy");
    assert_eq!(h.remote.live.load(Ordering::SeqCst), 1);
    h
}

// Multi-threaded, so a cancel that is not awaited would let the answer overtake the drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_generation_supersedes_running_work() {
    let h = held_deploy("supersede").await;

    let newer = h.send(Kind::Apply, 2).await;
    assert_eq!(newer.status(), StatusCode::ACCEPTED);
    assert_eq!(
        h.remote.live.load(Ordering::SeqCst),
        0,
        "the superseded deploy ended before the answer"
    );
    h.remote.hold.store(false, Ordering::SeqCst);
    let (ready, _) = h.settle(Kind::Apply, 2).await;
    assert_eq!(header(&ready, "x-spitzli-generation"), Some("2"));
    {
        let deploys = h.remote.deploys.lock().unwrap();
        assert_eq!(deploys.len(), 1, "the superseded attempt never deployed");
        assert_eq!(deploys[0].1, 2);
    }
    assert_eq!(h.send(Kind::Apply, 1).await.status(), StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deletion_cancels_and_awaits_the_running_apply() {
    let h = held_deploy("cancel").await;

    let delete = h.send(Kind::Delete, 2).await;
    assert_eq!(delete.status(), StatusCode::ACCEPTED);
    assert_eq!(
        h.remote.live.load(Ordering::SeqCst),
        0,
        "the apply ended before the answer"
    );
    h.remote.hold.store(false, Ordering::SeqCst);
    let (deleted, _) = h.settle(Kind::Delete, 2).await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(h.remote.deploys.lock().unwrap().is_empty());
    assert_eq!(
        h.record(),
        json!({"generation": 2, "kind": "delete", "progress": "storage_removal", "done": true})
    );
}

#[tokio::test]
async fn interrupted_and_failed_attempts_restart_with_fresh_values() {
    let mut h = Harness::start("restart").await;
    // A runner stopped in the middle of generation 1.
    std::fs::write(
        h.settings.state_dir.join(format!("{INSTANCE}.json")),
        r#"{"generation":1,"kind":"apply","progress":"deploy","done":false}"#,
    )
    .unwrap();
    h.restart().await;

    // The first answer after a transient failure is 503; the next request restarts.
    h.remote.fail_once.store(true, Ordering::SeqCst);
    let (failed, _) = h.settle(Kind::Apply, 1).await;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 1);
    let (ready, _) = h.settle(Kind::Apply, 1).await;
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(header(&ready, "x-spitzli-generation"), Some("1"));
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unsupported_engines_are_refused_without_fetching_values() {
    let h = Harness::start("engine").await;
    let refused = h.send_with(Kind::Apply, 1, "compose", RUNNER_TOKEN).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(h.core.values_fetched.load(Ordering::SeqCst), 0);
    assert!(h.log().is_empty());
}

#[test]
fn env_files_add_deployment_values_and_refuse_overrides() {
    let dir = temp_dir("env-files");
    std::fs::write(dir.join("token"), "secret\n").unwrap();
    let files = BTreeMap::from([("REGISTRY_TOKEN".to_owned(), dir.join("token"))]);
    let values = BTreeMap::from([("A".to_owned(), "1".to_owned())]);
    let merged = super::with_env_files(values, &files).ok().unwrap();
    assert_eq!(merged["REGISTRY_TOKEN"], "secret");
    assert_eq!(merged["A"], "1");
    let clash = BTreeMap::from([("REGISTRY_TOKEN".to_owned(), "x".to_owned())]);
    assert!(super::with_env_files(clash, &files).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn apply_reloads_env_files_and_retries_missing_files() {
    let mut h = Harness::start("env").await;
    let path = h.settings.token_file.with_file_name("registry-token");
    h.settings
        .env_files
        .insert("REGISTRY_TOKEN".into(), path.clone());
    h.restart().await;

    assert_eq!(
        h.send(Kind::Apply, 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(h.log().is_empty());

    for generation in [1, 2] {
        let value = format!("fixture-{generation}");
        std::fs::write(&path, format!("{value}\r\n")).unwrap();
        let (ready, _) = h.settle(Kind::Apply, generation).await;
        assert_eq!(ready.status(), StatusCode::OK);
        let mut expected = values_for(generation);
        expected.insert("REGISTRY_TOKEN".into(), value);
        let deploys = h.remote.deploys.lock().unwrap();
        assert_eq!(deploys.last().unwrap().3, expected);
    }
}

fn live_doc(revision: u64) -> Value {
    json!({
        "revision":revision,
        "health_path":format!("/ready/{revision}"),
        "bootstrap":{
            "k3s_channel":"v1.35",
            "helm_version":"v3.19.0",
            "helm_sha256":"a".repeat(64),
        }
    })
}

#[tokio::test]
async fn readiness_tracks_private_live_settings_without_disclosing_state() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mut h = Harness::start("live").await;
    let folder = temp_dir("live-cfg");
    let path = folder.join("current.json");
    let remote = ssh::Ssh::new(h.settings.bootstrap.clone(), h.settings.health_path.clone())
        .unwrap()
        .with_live(&path)
        .unwrap();
    let runner = Arc::new(Runner::open(&h.settings, remote).await.unwrap());
    let (origin, task) = crate::tests::serve(runner.clone().router()).await;
    h._stops.push(Box::new(AbortOnDrop(task)));
    h.origin = origin.as_str().trim_end_matches('/').into();
    let check = async |expected| {
        let response = h
            .client
            .get(origin.join("/healthz").unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert_eq!(header(&response, "cache-control"), Some("no-store"));
        assert!(response.bytes().await.unwrap().is_empty());
    };
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    write_atomic(&path, live_doc(0).to_string().as_bytes()).unwrap();
    check(StatusCode::NO_CONTENT).await;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    let target = folder.join("other");
    std::fs::rename(&path, &target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &path).unwrap();
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    write_atomic(&path, &[b' '; 8193]).unwrap();
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    for (field, value) in [
        ("/revision", json!(9_007_199_254_740_992_u64)),
        ("/health_path", json!("//other.example/path")),
        ("/health_path", json!("/a/../secret")),
        ("/health_path", json!("/ready?key=abc")),
        ("/bootstrap/k3s_channel", json!("v1..35")),
        ("/bootstrap/helm_version", json!("v3.1'; command")),
        ("/bootstrap/helm_sha256", json!("not-a-checksum")),
    ] {
        let mut bad = live_doc(1);
        *bad.pointer_mut(field).unwrap() = value;
        write_atomic(&path, bad.to_string().as_bytes()).unwrap();
        check(StatusCode::SERVICE_UNAVAILABLE).await;
    }
    let mut bad = live_doc(1);
    bad["env_files"] = json!({"override":"forbidden"});
    write_atomic(&path, bad.to_string().as_bytes()).unwrap();
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    assert_eq!(
        h.send(Kind::Apply, 1).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(runner.slots.lock().await.is_empty());
    write_atomic(&path, live_doc(2).to_string().as_bytes()).unwrap();
    check(StatusCode::NO_CONTENT).await;
    std::fs::remove_file(&h.settings.vm.rpc_token_file).unwrap();
    check(StatusCode::SERVICE_UNAVAILABLE).await;
    std::fs::remove_dir_all(folder).unwrap();
}
