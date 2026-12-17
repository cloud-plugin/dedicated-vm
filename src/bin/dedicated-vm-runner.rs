use cloud_plugin_dedicated_vm::{
    config_path,
    dedicated_vm::{Runner, Settings, serve, ssh::Ssh},
    read_settings, shutdown,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let path = config_path("usage: dedicated-vm-runner --config PATH")?;
    let settings: Settings = read_settings(&path)?;
    let remote = Ssh::new(settings.bootstrap.clone(), settings.health_path.clone())?;
    let runner = std::sync::Arc::new(Runner::open(&settings, remote).await?);
    serve(&settings, runner, shutdown()).await
}
