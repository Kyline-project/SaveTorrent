use crate::os_adapter::QuarantineBackend;
use librqbit::storage::{BoxStorageFactory, StorageFactory, StorageFactoryExt, TorrentStorage};
use librqbit::{ManagedTorrentShared, TorrentMetadata};
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub struct QuarantineStorageFactory {
    backend: Arc<dyn QuarantineBackend>,
    session_dir: PathBuf,
}

impl QuarantineStorageFactory {
    pub fn new(backend: Arc<dyn QuarantineBackend>, session_dir: PathBuf) -> Self {
        Self {
            backend,
            session_dir,
        }
    }
}

impl StorageFactory for QuarantineStorageFactory {
    type Storage = QuarantineTorrentStorage;

    fn create(
        &self,
        _shared: &ManagedTorrentShared,
        _metadata: &TorrentMetadata,
    ) -> anyhow::Result<Self::Storage> {
        Ok(QuarantineTorrentStorage {
            backend: self.backend.clone(),
            session_dir: self.session_dir.clone(),
            active: Arc::new(RwLock::new(true)),
        })
    }

    fn clone_box(&self) -> BoxStorageFactory {
        self.clone().boxed()
    }
}

pub struct QuarantineTorrentStorage {
    backend: Arc<dyn QuarantineBackend>,
    session_dir: PathBuf,
    active: Arc<RwLock<bool>>,
}

impl QuarantineTorrentStorage {
    fn ensure_active(&self) -> anyhow::Result<()> {
        if !*self.active.read() {
            anyhow::bail!("quarantine storage handle has been detached (paused)");
        }
        Ok(())
    }
}

impl TorrentStorage for QuarantineTorrentStorage {
    fn init(
        &mut self,
        _shared: &ManagedTorrentShared,
        metadata: &TorrentMetadata,
    ) -> anyhow::Result<()> {
        for (file_id, fi) in metadata.file_infos.iter().enumerate() {
            if fi.attrs.padding {
                continue;
            }
            self.backend
                .allocate_file_blob(&self.session_dir, file_id, fi.len)?;
        }
        Ok(())
    }

    fn pread_exact(&self, file_id: usize, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        self.ensure_active()?;
        self.backend
            .pread_blob(&self.session_dir, file_id, offset, buf)
    }

    fn pwrite_all(&self, file_id: usize, offset: u64, buf: &[u8]) -> anyhow::Result<()> {
        self.ensure_active()?;
        self.backend
            .pwrite_blob(&self.session_dir, file_id, offset, buf)
    }

    fn remove_file(&self, file_id: usize, _filename: &Path) -> anyhow::Result<()> {
        self.backend.delete_blob(&self.session_dir, file_id)
    }

    fn remove_directory_if_empty(&self, _path: &Path) -> anyhow::Result<()> {
        // Flat blob layout creates no untrusted torrent directories inside quarantine.
        Ok(())
    }

    fn ensure_file_length(&self, file_id: usize, length: u64) -> anyhow::Result<()> {
        self.ensure_active()?;
        self.backend
            .allocate_file_blob(&self.session_dir, file_id, length)?;
        Ok(())
    }

    fn take(&self) -> anyhow::Result<Box<dyn TorrentStorage>> {
        *self.active.write() = false;
        Ok(Box::new(QuarantineTorrentStorage {
            backend: self.backend.clone(),
            session_dir: self.session_dir.clone(),
            active: Arc::new(RwLock::new(true)),
        }))
    }
}
