//! Bitácora de cambios: una línea por cambio, `<crc32> <json>\n`, sincronizada antes de cada commit.
//! Es la fuente de verdad: la base SQLite se puede reconstruir reproduciéndola.
use crate::StoreError;
use crate::ops::Op;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn encode(e: &Entry) -> Result<Vec<u8>, StoreError> {
    let json = serde_json::to_vec(e)?;
    let mut line = format!("{:08x} ", crc32fast::hash(&json)).into_bytes();
    line.extend_from_slice(&json);
    line.push(b'\n');
    Ok(line)
}

fn decode(line: &[u8]) -> Option<Entry> {
    if line.len() < 10 || line[8] != b' ' {
        return None;
    }
    let crc = u32::from_str_radix(std::str::from_utf8(&line[..8]).ok()?, 16).ok()?;
    let json = &line[9..];
    if crc32fast::hash(json) != crc {
        return None;
    }
    serde_json::from_slice(json).ok()
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub op: Op,
}

pub struct Journal {
    path: PathBuf,
    file: File,
    sync: bool,
    last_seq: u64,
}

impl Journal {
    /// Abre (o crea) la bitácora. Una última línea incompleta (escritura cortada) se descarta.
    pub fn open(path: &Path, sync: bool) -> Result<(Journal, Vec<Entry>), StoreError> {
        let mut data = Vec::new();
        let created = !path.exists();
        if !created {
            File::open(path)?.read_to_end(&mut data)?;
        }
        let mut entries = Vec::new();
        let mut valid_len = 0usize;
        let mut pos = 0usize;
        let mut bad_at: Option<usize> = None;
        while pos < data.len() {
            let end = data[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| pos + i);
            let Some(end) = end else {
                break; // última línea sin terminar: escritura cortada
            };
            match decode(&data[pos..end]) {
                Some(e) if bad_at.is_none() => {
                    let expected = entries.last().map(|x: &Entry| x.seq + 1).unwrap_or(1);
                    if e.seq != expected {
                        return Err(StoreError::Corrupt(format!(
                            "secuencia {} donde se esperaba {expected}",
                            e.seq
                        )));
                    }
                    entries.push(e);
                    valid_len = end + 1;
                }
                Some(_) => {
                    return Err(StoreError::Corrupt(format!(
                        "línea dañada en el byte {} seguida de cambios válidos",
                        bad_at.unwrap_or(0)
                    )));
                }
                None => {
                    bad_at.get_or_insert(pos);
                }
            }
            pos = end + 1;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        if valid_len < data.len() {
            file.set_len(valid_len as u64)?;
            file.sync_all()?;
        }
        if created
            && sync
            && let Some(dir) = path.parent()
        {
            File::open(dir)?.sync_all()?;
        }
        let last_seq = entries.last().map(|e| e.seq).unwrap_or(0);
        Ok((
            Journal {
                path: path.to_path_buf(),
                file,
                sync,
                last_seq,
            },
            entries,
        ))
    }
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
    /// Añade los cambios con números consecutivos y sincroniza. Devuelve las entradas escritas.
    pub fn append(&mut self, ops: Vec<Op>) -> Result<Vec<Entry>, StoreError> {
        let mut buf = Vec::new();
        let mut out = Vec::with_capacity(ops.len());
        let mut seq = self.last_seq;
        for op in ops {
            seq += 1;
            let e = Entry { seq, op };
            buf.extend_from_slice(&encode(&e)?);
            out.push(e);
        }
        self.file.write_all(&buf)?;
        if self.sync {
            self.file.sync_data()?;
        }
        self.last_seq = seq;
        Ok(out)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn op(n: &str) -> Op {
        Op::DomainAdd { name: n.into() }
    }

    #[test]
    fn appended_entries_are_read_back_in_order() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("journal.log");
        let (mut j, prev) = Journal::open(&p, true).unwrap();
        assert!(prev.is_empty());
        let w = j.append(vec![op("a.test"), op("b.test")]).unwrap();
        assert_eq!(w.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
        j.append(vec![op("c.test")]).unwrap();
        drop(j);
        let (j, all) = Journal::open(&p, true).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[2],
            Entry {
                seq: 3,
                op: op("c.test")
            }
        );
        assert_eq!(j.last_seq(), 3);
    }

    #[test]
    fn torn_last_line_is_dropped_and_appends_continue() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("journal.log");
        let (mut j, _) = Journal::open(&p, true).unwrap();
        j.append(vec![op("a.test")]).unwrap();
        drop(j);
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"deadbeef {\"seq\":2,\"op\":{\"Doma").unwrap();
        drop(f);
        let (mut j, all) = Journal::open(&p, true).unwrap();
        assert_eq!(all.len(), 1);
        j.append(vec![op("b.test")]).unwrap();
        drop(j);
        let (_, all) = Journal::open(&p, true).unwrap();
        assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn corruption_before_the_last_line_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("journal.log");
        let (mut j, _) = Journal::open(&p, true).unwrap();
        j.append(vec![op("a.test"), op("b.test")]).unwrap();
        drop(j);
        let s = std::fs::read_to_string(&p)
            .unwrap()
            .replacen("a.test", "x.test", 1);
        std::fs::write(&p, s).unwrap();
        assert!(Journal::open(&p, true).is_err());
    }
}
