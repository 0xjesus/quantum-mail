//! Cuerpos de mensaje como archivos inmutables `blobs/ab/<blake3>`.
use crate::StoreError;
use qm_types::BlobId;
use rayon::prelude::*;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

pub struct BlobStore {
    root: PathBuf,
    sync: bool,
}

impl BlobStore {
    pub fn open(root: &Path, sync: bool) -> Result<Self, StoreError> {
        let tmp = root.join("tmp");
        fs::create_dir_all(&tmp)?;
        // Restos de escrituras cortadas: nunca se confirmaron, se borran.
        for e in fs::read_dir(&tmp)? {
            let _ = fs::remove_file(e?.path());
        }
        Ok(BlobStore {
            root: root.to_path_buf(),
            sync,
        })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    fn write_tmp(&self, id: &BlobId, bytes: &[u8], fsync: bool) -> Result<PathBuf, StoreError> {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{}.{}.{n}", id.to_hex(), std::process::id()));
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        if fsync {
            f.sync_all()?;
        }
        Ok(tmp)
    }
    fn ensure_parent(&self, path: &Path) -> Result<bool, StoreError> {
        let parent = path.parent().expect("blob con carpeta");
        if parent.is_dir() {
            return Ok(false);
        }
        fs::create_dir_all(parent)?;
        Ok(true)
    }
    pub fn id_of(bytes: &[u8]) -> BlobId {
        BlobId(*blake3::hash(bytes).as_bytes())
    }
    pub fn path(&self, id: &BlobId) -> PathBuf {
        let h = id.to_hex();
        self.root.join(&h[..2]).join(h)
    }
    /// Guarda el cuerpo y no vuelve hasta que está en disco (archivo y carpeta sincronizados).
    pub fn put(&self, bytes: &[u8]) -> Result<BlobId, StoreError> {
        let id = Self::id_of(bytes);
        let path = self.path(&id);
        if path.exists() {
            return Ok(id);
        }
        let tmp = self.write_tmp(&id, bytes, self.sync)?;
        let created = self.ensure_parent(&path)?;
        fs::rename(&tmp, &path)?;
        if self.sync {
            sync_dir(path.parent().expect("carpeta"))?;
            if created {
                sync_dir(&self.root)?;
            }
        }
        Ok(id)
    }
    /// Guarda muchos cuerpos en paralelo y sincroniza el sistema de archivos una sola vez.
    pub fn put_many(&self, items: &[Vec<u8>]) -> Result<Vec<BlobId>, StoreError> {
        let ids = items
            .par_iter()
            .map(|bytes| {
                let id = Self::id_of(bytes);
                let path = self.path(&id);
                if !path.exists() {
                    let tmp = self.write_tmp(&id, bytes, false)?;
                    self.ensure_parent(&path)?;
                    fs::rename(&tmp, &path)?;
                }
                Ok(id)
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        if self.sync {
            let dir = File::open(&self.root)?;
            rustix::fs::syncfs(&dir).map_err(std::io::Error::from)?;
        }
        Ok(ids)
    }
    pub fn get(&self, id: &BlobId) -> Result<Vec<u8>, StoreError> {
        fs::read(self.path(id)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => StoreError::NotFound(format!("blob {id}")),
            _ => StoreError::Io(e),
        })
    }
    pub fn exists(&self, id: &BlobId) -> bool {
        self.path(id).exists()
    }
    /// Relee el archivo y comprueba que su hash coincide con su nombre.
    pub fn verify(&self, id: &BlobId) -> Result<bool, StoreError> {
        Ok(Self::id_of(&self.get(id)?) == *id)
    }
    pub fn list(&self) -> Result<Vec<BlobId>, StoreError> {
        let mut out = Vec::new();
        for d in fs::read_dir(&self.root)? {
            let d = d?;
            let name = d.file_name();
            let name = name.to_string_lossy();
            if name.len() != 2 || !d.file_type()?.is_dir() {
                continue;
            }
            for f in fs::read_dir(d.path())? {
                let f = f?;
                if let Ok(id) = BlobId::from_hex(&f.file_name().to_string_lossy()) {
                    out.push(id);
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, BlobStore) {
        let d = tempfile::tempdir().unwrap();
        let s = BlobStore::open(&d.path().join("blobs"), true).unwrap();
        (d, s)
    }

    #[test]
    fn put_then_get_returns_same_bytes_under_hash_path() {
        let (_d, s) = store();
        let id = s.put(b"Subject: hola\r\n\r\ncuerpo\r\n").unwrap();
        assert_eq!(id, BlobStore::id_of(b"Subject: hola\r\n\r\ncuerpo\r\n"));
        assert_eq!(s.get(&id).unwrap(), b"Subject: hola\r\n\r\ncuerpo\r\n");
        let p = s.path(&id);
        assert!(p.exists());
        assert_eq!(
            p.parent().unwrap().file_name().unwrap().to_str().unwrap(),
            &id.to_hex()[..2]
        );
    }

    #[test]
    fn same_content_is_stored_once_and_no_temp_files_remain() {
        let (_d, s) = store();
        let a = s.put(b"x").unwrap();
        let b = s.put(b"x").unwrap();
        assert_eq!(a, b);
        assert_eq!(s.list().unwrap(), vec![a]);
        let tmp = s.root.join("tmp");
        assert_eq!(std::fs::read_dir(tmp).unwrap().count(), 0);
    }

    #[test]
    fn verify_detects_corruption() {
        let (_d, s) = store();
        let id = s.put(b"original").unwrap();
        assert!(s.verify(&id).unwrap());
        std::fs::write(s.path(&id), b"alterado").unwrap();
        assert!(!s.verify(&id).unwrap());
    }

    #[test]
    fn put_many_stores_all_in_order() {
        let (_d, s) = store();
        let items: Vec<Vec<u8>> = (0..50).map(|i| format!("m{i}").into_bytes()).collect();
        let ids = s.put_many(&items).unwrap();
        assert_eq!(ids.len(), 50);
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(s.get(id).unwrap(), items[i]);
        }
    }

    #[test]
    fn get_missing_blob_is_an_error() {
        let (_d, s) = store();
        assert!(s.get(&BlobId([7; 32])).is_err());
    }
}
