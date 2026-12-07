//! Respaldo cifrado y restauración.
//!
//! Qué entra: la bitácora (hasta su último `\n`: la base entera se reconstruye de ella), los cuerpos de mensaje y una
//! copia coherente de la cola (`VACUUM INTO`). Lo derivado (`index.db`, `search.db`) no entra: se rehace al restaurar.
//! No hace falta detener el servidor: la bitácora solo crece y un cuerpo se escribe antes que la línea que lo usa, así
//! que todo cuerpo nombrado en la bitácora copiada ya existe.
//!
//! Formato: `QMBACKUP1\n`, 8 bytes al azar, y bloques `u32 largo ‖ AES-256-GCM(≤ 1 MiB)`. El nonce de cada bloque es
//! `azar ‖ número de bloque`, y el último bloque lleva una marca en los datos asociados, así que un archivo alterado,
//! reordenado o cortado no se descifra. Dentro: registros `tipo ‖ u16 largo del nombre ‖ nombre ‖ u64 largo ‖ datos`.
//! La llave es un archivo aparte (`admin key init`), nunca la llave maestra ni nada que viva en el respaldo.
use qm_auth::vault::MasterKey;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"QMBACKUP1\n";
const BLOCK: usize = 1 << 20;
const AAD: &[u8] = b"quantum-mail respaldo v1";

type R<T> = Result<T, String>;

fn nonce(prefix: &[u8; 8], n: u32) -> [u8; 12] {
    let mut x = [0u8; 12];
    x[..8].copy_from_slice(prefix);
    x[8..].copy_from_slice(&n.to_be_bytes());
    x
}

fn aad(last: bool) -> Vec<u8> {
    let mut a = AAD.to_vec();
    a.push(u8::from(last));
    a
}

struct Sealer<'k, W: Write> {
    key: &'k MasterKey,
    out: W,
    prefix: [u8; 8],
    n: u32,
    buf: Vec<u8>,
    written: u64,
}

impl<'k, W: Write> Sealer<'k, W> {
    fn new(key: &'k MasterKey, mut out: W) -> io::Result<Self> {
        let mut prefix = [0u8; 8];
        getrandom::fill(&mut prefix).map_err(|e| io::Error::other(e.to_string()))?;
        out.write_all(MAGIC)?;
        out.write_all(&prefix)?;
        Ok(Sealer {
            key,
            out,
            prefix,
            n: 0,
            buf: Vec::with_capacity(BLOCK + 16),
            written: 0,
        })
    }

    fn flush_block(&mut self, last: bool) -> io::Result<()> {
        if self.n == u32::MAX {
            return Err(io::Error::other("respaldo demasiado grande"));
        }
        let mut b = std::mem::take(&mut self.buf);
        self.key
            .seal_block(nonce(&self.prefix, self.n), &aad(last), &mut b)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.out.write_all(&(b.len() as u32).to_be_bytes())?;
        self.out.write_all(&b)?;
        self.written += 4 + b.len() as u64;
        self.n += 1;
        b.clear();
        self.buf = b;
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        self.flush_block(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealer<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = BLOCK - self.buf.len();
        let n = room.min(data.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == BLOCK {
            self.flush_block(false)?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
enum OpenError {
    Io(io::Error),
    Format(&'static str),
    Tampered,
    Truncated,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "{e}"),
            OpenError::Format(m) => write!(f, "{m}"),
            OpenError::Tampered => {
                write!(f, "el respaldo fue alterado o no corresponde a esta llave")
            }
            OpenError::Truncated => write!(f, "el respaldo está incompleto (archivo cortado)"),
        }
    }
}

struct Opener<'k, Rd: Read> {
    key: &'k MasterKey,
    input: Rd,
    prefix: [u8; 8],
    n: u32,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<'k, Rd: Read> Opener<'k, Rd> {
    fn new(key: &'k MasterKey, mut input: Rd) -> Result<Self, OpenError> {
        let mut head = [0u8; 18];
        input
            .read_exact(&mut head)
            .map_err(|_| OpenError::Format("no es un respaldo de quantum-mail"))?;
        if &head[..10] != MAGIC {
            return Err(OpenError::Format("no es un respaldo de quantum-mail"));
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&head[10..]);
        Ok(Opener {
            key,
            input,
            prefix,
            n: 0,
            buf: vec![],
            pos: 0,
            done: false,
        })
    }

    fn next_block(&mut self) -> Result<(), OpenError> {
        let mut len = [0u8; 4];
        match self.input.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(OpenError::Truncated),
            Err(e) => return Err(OpenError::Io(e)),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len > BLOCK + 16 {
            return Err(OpenError::Tampered);
        }
        let mut b = vec![0u8; len];
        match self.input.read_exact(&mut b) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(OpenError::Truncated),
            Err(e) => return Err(OpenError::Io(e)),
        }
        let nonce = nonce(&self.prefix, self.n);
        let mut try_last = b.clone();
        if self.key.open_block(nonce, &aad(false), &mut b).is_ok() {
            self.buf = b;
        } else if self
            .key
            .open_block(nonce, &aad(true), &mut try_last)
            .is_ok()
        {
            self.buf = try_last;
            self.done = true;
            let mut extra = [0u8; 1];
            if self.input.read(&mut extra).map_err(OpenError::Io)? != 0 {
                return Err(OpenError::Tampered);
            }
        } else {
            return Err(OpenError::Tampered);
        }
        self.n += 1;
        self.pos = 0;
        Ok(())
    }

    fn read_exact_or(&mut self, out: &mut [u8]) -> Result<bool, OpenError> {
        let mut filled = 0;
        while filled < out.len() {
            if self.pos == self.buf.len() {
                if self.done {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(OpenError::Truncated);
                }
                self.next_block()?;
                continue;
            }
            let n = (self.buf.len() - self.pos).min(out.len() - filled);
            out[filled..filled + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            filled += n;
        }
        Ok(true)
    }
}

fn record<W: Write>(
    w: &mut W,
    kind: u8,
    name: &str,
    len: u64,
    data: &mut dyn Read,
) -> io::Result<()> {
    w.write_all(&[kind])?;
    w.write_all(&(name.len() as u16).to_be_bytes())?;
    w.write_all(name.as_bytes())?;
    w.write_all(&len.to_be_bytes())?;
    let copied = io::copy(&mut data.take(len), w)?;
    if copied != len {
        return Err(io::Error::other(format!(
            "{name}: cambió de tamaño mientras se copiaba"
        )));
    }
    Ok(())
}

pub struct Summary {
    pub journal_bytes: u64,
    pub blobs: u64,
    pub blob_bytes: u64,
    pub queue: bool,
    pub out_bytes: u64,
}

/// Escribe el respaldo de `data` en `out` (primero a `out.tmp`, y se renombra al terminar).
pub fn backup(data: &Path, key: &MasterKey, out: &Path) -> R<Summary> {
    let journal_path = data.join("journal.log");
    if !journal_path.exists() {
        return Err(format!("no hay bitácora en {}", data.display()));
    }
    let tmp = out.with_extension("tmp");
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode_0600()
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut w =
        Sealer::new(key, BufWriter::with_capacity(BLOCK, file)).map_err(|e| e.to_string())?;
    let mut s = Summary {
        journal_bytes: 0,
        blobs: 0,
        blob_bytes: 0,
        queue: false,
        out_bytes: 0,
    };
    let result = (|| -> R<()> {
        // 1. Bitácora hasta el último salto de línea (una línea a medio escribir no cuenta).
        let journal = fs::read(&journal_path).map_err(|e| format!("bitácora: {e}"))?;
        let end = journal
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        s.journal_bytes = end as u64;
        record(
            &mut w,
            b'J',
            "journal.log",
            end as u64,
            &mut &journal[..end],
        )
        .map_err(|e| e.to_string())?;
        drop(journal);
        // 2. Cuerpos (después de la bitácora: así existen todos los que nombra).
        let blobs = data.join("blobs");
        let mut dirs: Vec<PathBuf> = match fs::read_dir(&blobs) {
            Ok(rd) => rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect(),
            Err(_) => vec![],
        };
        dirs.sort();
        for dir in dirs {
            let prefix = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if prefix.len() != 2 {
                continue; // tmp
            }
            let mut files: Vec<PathBuf> = fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            files.sort();
            for f in files {
                let Some(name) = f.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.len() != 64 || !name.starts_with(prefix) {
                    continue;
                }
                let mut fh = File::open(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                let len = fh.metadata().map_err(|e| e.to_string())?.len();
                record(&mut w, b'B', name, len, &mut fh).map_err(|e| e.to_string())?;
                s.blobs += 1;
                s.blob_bytes += len;
            }
        }
        // 3. Cola: copia coherente aunque el servidor la esté usando.
        let qdb = data.join("queue").join("queue.db");
        if qdb.exists() {
            let snap = tmp.with_extension("cola");
            let _ = fs::remove_file(&snap);
            let c = rusqlite::Connection::open_with_flags(
                &qdb,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|e| format!("cola: {e}"))?;
            c.busy_timeout(std::time::Duration::from_secs(10))
                .map_err(|e| e.to_string())?;
            c.execute("VACUUM INTO ?1", [snap.to_string_lossy()])
                .map_err(|e| format!("cola: {e}"))?;
            drop(c);
            let mut fh = File::open(&snap).map_err(|e| e.to_string())?;
            let len = fh.metadata().map_err(|e| e.to_string())?.len();
            let r = record(&mut w, b'Q', "queue.db", len, &mut fh).map_err(|e| e.to_string());
            let _ = fs::remove_file(&snap);
            r?;
            s.queue = true;
        }
        // 4. Cierre con los conteos, para comprobar al restaurar.
        let end = format!("{} {} {}", s.journal_bytes, s.blobs, u8::from(s.queue));
        record(&mut w, b'Z', &end, 0, &mut io::empty()).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let file = w
        .finish()
        .map_err(|e| e.to_string())?
        .into_inner()
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    s.out_bytes = file.metadata().map_err(|e| e.to_string())?.len();
    fs::rename(&tmp, out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(s)
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}
impl Mode0600 for fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
}

/// Restaura en `dst` (que no debe tener datos). Primero descifra y comprueba todo en `dst.restaurando`; solo si el
/// archivo entero es válido lo mueve a `dst` y reconstruye la base desde la bitácora.
pub fn restore(input: &Path, key: &MasterKey, dst: &Path) -> R<Summary> {
    if dst.join("journal.log").exists() || dst.join("index.db").exists() {
        return Err(format!(
            "{} ya tiene datos: restaure en un directorio vacío",
            dst.display()
        ));
    }
    if dst.exists()
        && fs::read_dir(dst)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err(format!("{} no está vacío", dst.display()));
    }
    let work = dst.with_extension("restaurando");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(work.join("blobs")).map_err(|e| e.to_string())?;
    let r = unpack(input, key, &work);
    let s = match r {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_dir_all(&work);
            return Err(e);
        }
    };
    if dst.exists() {
        fs::remove_dir(dst).map_err(|e| e.to_string())?;
    }
    fs::rename(&work, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    Ok(s)
}

fn unpack(input: &Path, key: &MasterKey, work: &Path) -> R<Summary> {
    let f = File::open(input).map_err(|e| format!("{}: {e}", input.display()))?;
    let mut r = Opener::new(key, BufReader::with_capacity(BLOCK, f)).map_err(|e| e.to_string())?;
    let mut s = Summary {
        journal_bytes: 0,
        blobs: 0,
        blob_bytes: 0,
        queue: false,
        out_bytes: 0,
    };
    let mut ended = false;
    let mut head = [0u8; 3];
    while r.read_exact_or(&mut head).map_err(|e| e.to_string())? {
        let kind = head[0];
        let nlen = u16::from_be_bytes([head[1], head[2]]) as usize;
        let mut name = vec![0u8; nlen];
        let mut len = [0u8; 8];
        if !r.read_exact_or(&mut name).map_err(|e| e.to_string())?
            || !r.read_exact_or(&mut len).map_err(|e| e.to_string())?
        {
            return Err(OpenError::Truncated.to_string());
        }
        let name = String::from_utf8(name).map_err(|_| OpenError::Tampered.to_string())?;
        let len = u64::from_be_bytes(len);
        if ended {
            return Err("hay datos después del cierre del respaldo".into());
        }
        let (path, check_blob) = match kind {
            b'J' if name == "journal.log" => (work.join("journal.log"), false),
            b'B' if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) => {
                let d = work.join("blobs").join(&name[..2]);
                fs::create_dir_all(&d).map_err(|e| e.to_string())?;
                (d.join(&name), true)
            }
            b'Q' if name == "queue.db" => {
                fs::create_dir_all(work.join("queue")).map_err(|e| e.to_string())?;
                (work.join("queue").join("queue.db"), false)
            }
            b'Z' => {
                let want = format!("{} {} {}", s.journal_bytes, s.blobs, u8::from(s.queue));
                if name != want {
                    return Err(format!(
                        "el respaldo no cuadra: dice {name}, se leyó {want}"
                    ));
                }
                ended = true;
                continue;
            }
            _ => {
                return Err(format!(
                    "registro desconocido en el respaldo: {}",
                    kind as char
                ));
            }
        };
        let mut out = BufWriter::new(File::create(&path).map_err(|e| e.to_string())?);
        let mut hasher = check_blob.then(blake3::Hasher::new);
        let mut left = len;
        let mut chunk = vec![0u8; 256 * 1024];
        while left > 0 {
            let n = (chunk.len() as u64).min(left) as usize;
            if !r
                .read_exact_or(&mut chunk[..n])
                .map_err(|e| e.to_string())?
            {
                return Err(OpenError::Truncated.to_string());
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&chunk[..n]);
            }
            out.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
            left -= n as u64;
        }
        out.into_inner()
            .map_err(|e| e.to_string())?
            .sync_all()
            .map_err(|e| e.to_string())?;
        match kind {
            b'J' => s.journal_bytes = len,
            b'B' => {
                if hasher.map(|h| h.finalize().to_hex().to_string()) != Some(name.clone()) {
                    return Err(format!("el cuerpo {name} no tiene el hash de su nombre"));
                }
                s.blobs += 1;
                s.blob_bytes += len;
            }
            b'Q' => s.queue = true,
            _ => {}
        }
    }
    if !ended {
        return Err(OpenError::Truncated.to_string());
    }
    Ok(s)
}
