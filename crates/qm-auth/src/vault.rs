//! Secretos en reposo (llaves DKIM, credenciales de relevo): AES-256-GCM con una llave maestra que vive en un
//! archivo `0600` fuera del repo y fuera de la base. El texto cifrado va ligado a una etiqueta (la clave del ajuste),
//! así que un secreto copiado a otro ajuste no se descifra.
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const PREFIX: &str = "qm1:";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("{0} ya existe; no se sobrescribe una llave maestra")]
    Exists(PathBuf),
    #[error("{0} es legible por otros usuarios; debe ser 0600")]
    Permissions(PathBuf),
    #[error("la llave maestra no tiene el formato esperado (64 caracteres hex)")]
    Format,
    #[error("no se pudo descifrar el secreto (llave maestra distinta o dato alterado)")]
    Decrypt,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

pub struct MasterKey {
    key: LessSafeKey,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(…)")
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("generador aleatorio del sistema");
    b
}

impl MasterKey {
    /// Crea una llave nueva en `path` con permisos 0600. Nunca sobrescribe.
    pub fn generate(path: &Path) -> Result<(), SecretError> {
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(SecretError::Exists(path.to_path_buf()));
            }
            Err(e) => return Err(e.into()),
        };
        f.write_all(format!("{}\n", hex::encode(random::<32>())).as_bytes())?;
        f.sync_all()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<MasterKey, SecretError> {
        let meta = std::fs::metadata(path)?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(SecretError::Permissions(path.to_path_buf()));
        }
        let text = std::fs::read_to_string(path)?;
        let bytes = hex::decode(text.trim()).map_err(|_| SecretError::Format)?;
        if bytes.len() != 32 {
            return Err(SecretError::Format);
        }
        let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| SecretError::Format)?;
        Ok(MasterKey {
            key: LessSafeKey::new(key),
        })
    }

    /// Cifra `plain` ligado a `label`. Resultado: `qm1:<base64(nonce ‖ cifrado ‖ etiqueta)>`.
    pub fn seal(&self, label: &str, plain: &[u8]) -> Result<String, SecretError> {
        let nonce = random::<NONCE_LEN>();
        let mut buf = plain.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(label.as_bytes()),
                &mut buf,
            )
            .map_err(|_| SecretError::Decrypt)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(format!("{PREFIX}{}", B64.encode(out)))
    }

    /// Cifra un bloque en su lugar con un nonce dado (para flujos por bloques). El llamador garantiza que el nonce
    /// no se repite con esta llave.
    pub fn seal_block(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), SecretError> {
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buf)
            .map_err(|_| SecretError::Decrypt)
    }

    /// Descifra un bloque de [`seal_block`](Self::seal_block); deja el texto en claro en `buf`.
    pub fn open_block(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<(), SecretError> {
        let n = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buf)
            .map_err(|_| SecretError::Decrypt)?
            .len();
        buf.truncate(n);
        Ok(())
    }

    pub fn open(&self, label: &str, sealed: &str) -> Result<Vec<u8>, SecretError> {
        let raw = sealed
            .strip_prefix(PREFIX)
            .and_then(|b| B64.decode(b).ok())
            .ok_or(SecretError::Decrypt)?;
        if raw.len() < NONCE_LEN + 16 {
            return Err(SecretError::Decrypt);
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| SecretError::Decrypt)?;
        let mut buf = ct.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(label.as_bytes()), &mut buf)
            .map_err(|_| SecretError::Decrypt)?;
        Ok(plain.to_vec())
    }
}
