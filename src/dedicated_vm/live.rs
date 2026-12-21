//! A deployment-pinned directory and one validated settings snapshot per apply.
//! Only runner software pins and the HTTPS health path are configurable here.
use super::{ssh::Bootstrap, valid_health_path};
use anyhow::{Context, ensure};
use rustix::fs::{Mode, OFlags, open, openat};
use serde::Deserialize;
use std::{
    fs::File,
    io::Read,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
};

const LIMIT: u64 = 8192;

pub(super) struct LiveFile {
    dir: OwnedFd,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub revision: u64,
    pub health_path: String,
    pub bootstrap: Bootstrap,
}

impl LiveFile {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        ensure!(
            path.is_absolute(),
            "live settings need an absolute file path"
        );
        let parent = path.parent().context("missing live settings directory")?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .context("invalid live settings filename")?;
        let dir = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            dir,
            name: name.to_owned(),
        })
    }

    pub fn read(&self) -> Option<Document> {
        let fd = openat(
            &self.dir,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .ok()?;
        let file = File::from(fd);
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o600
            || meta.len() > LIMIT
        {
            return None;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
        file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() > LIMIT as usize {
            return None;
        }
        let doc: Document = serde_json::from_slice(&bytes).ok()?;
        if doc.revision > 9_007_199_254_740_991
            || !valid_health_path(&doc.health_path)
            || doc.health_path.contains("//")
            || doc.health_path.split('/').any(|p| matches!(p, "." | ".."))
            || !numeric_version(&doc.bootstrap.k3s_channel, 2..=3)
            || !numeric_version(&doc.bootstrap.helm_version, 3..=3)
            || doc.bootstrap.validate().is_err()
        {
            return None;
        }
        Some(doc)
    }
}

fn numeric_version(value: &str, counts: std::ops::RangeInclusive<usize>) -> bool {
    let Some(rest) = value.strip_prefix('v') else {
        return false;
    };
    counts.contains(&rest.split('.').count())
        && rest.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
}
