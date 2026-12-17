use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use plugin_server::secrets::InstallationSecrets;
use serde::de::DeserializeOwned;

pub mod dedicated_vm;

#[cfg(test)]
mod tests;

pub async fn shutdown() {
    if plugin_server::shutdown_signal().await.is_err() {
        tracing::error!("could not install plugin shutdown handler");
    }
}

pub fn config_path(usage: &'static str) -> anyhow::Result<PathBuf> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [flag, file] = args.as_slice() else {
        anyhow::bail!("{usage}")
    };
    ensure!(flag == "--config", "{usage}");
    Ok(PathBuf::from(file))
}

pub fn read_settings<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text = std::fs::read(path).context("open provider settings")?;
    ensure!(text.len() <= 65536, "provider settings exceed 64 KiB");
    yaml_serde::from_slice(&text).map_err(|_| anyhow::anyhow!("invalid provider settings"))
}

#[derive(Clone)]
struct TokenFile {
    store: InstallationSecrets,
    name: String,
}

impl TokenFile {
    fn open(path: &Path) -> anyhow::Result<Self> {
        let parent = path.parent().context("missing secret directory")?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid secret file")?;
        let root = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let store = InstallationSecrets::mount(root, [name])?;
        Ok(Self {
            store,
            name: name.to_owned(),
        })
    }

    async fn read(&self, max_bytes: usize) -> anyhow::Result<String> {
        let value = self.store.read(&self.name).await?;
        let value = std::str::from_utf8(value.expose())?.trim_end_matches(['\r', '\n']);
        ensure!(
            (1..=max_bytes).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic()),
            "invalid provider token"
        );
        Ok(value.to_owned())
    }
}

pub async fn secret(path: &Path) -> anyhow::Result<String> {
    TokenFile::open(path)?.read(1024).await
}
