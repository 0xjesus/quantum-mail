//! Estado de la carpeta seleccionada: la vista de la sesión (números de secuencia ↔ UID y banderas) y su puesta al
//! día contra el almacén, que produce las respuestas `EXISTS`, `RECENT`, `EXPUNGE` y `FETCH (FLAGS ...)`.
use qm_store::{Mailbox, Result, queries};
use qm_types::{BlobId, FlagSet, MailboxId, Uid};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct Msg {
    pub uid: u32,
    pub flags: FlagSet,
    /// Cuerpo, tamaño y fecha interna: se guardan en la vista para poder servir un mensaje que otra sesión ya
    /// borró y que esta todavía no informó (RFC 2180 §4.1.1). Los cuerpos no se borran al hacer EXPUNGE.
    pub blob: BlobId,
    pub size: u64,
    pub internal_date: i64,
    /// Id del mensaje en el almacén (lo usa el índice de búsqueda).
    pub message: i64,
}

impl Msg {
    fn from_entry(e: qm_store::MailboxEntry) -> Msg {
        Msg {
            uid: e.uid.0,
            flags: e.flags,
            blob: e.blob,
            size: e.size,
            internal_date: e.internal_date,
            message: e.message.0,
        }
    }
}

#[derive(Debug)]
pub struct Selected {
    pub id: MailboxId,
    pub name: String,
    pub readonly: bool,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub modseq: u64,
    pub msgs: Vec<Msg>,
    pub recent: HashSet<u32>,
    /// Palabras clave ya anunciadas en `* FLAGS`: un cliente no debe ver una que no se anunció antes.
    pub keywords: Vec<String>,
}

/// Lo leído del almacén para poner al día la vista.
pub struct Snapshot {
    mailbox: Option<Mailbox>,
    changed: Vec<(Uid, FlagSet)>,
    new: Vec<qm_store::MailboxEntry>,
    all: Option<Vec<Uid>>,
}

/// `\Recent`: cada mensaje es reciente para una sola sesión, la primera que lo ve (RFC 3501 §2.3.2).
#[derive(Default)]
pub struct RecentTracker(Mutex<HashMap<MailboxId, u32>>);

impl RecentTracker {
    /// UID mayor ya reclamado; la primera vez se toma `uidnext - 1` (lo que ya estaba no es reciente).
    fn claimed(&self, id: MailboxId, uidnext: u32) -> u32 {
        *self
            .0
            .lock()
            .expect("lock")
            .entry(id)
            .or_insert(uidnext.saturating_sub(1))
    }
    /// Reclama los UID nuevos: devuelve los que son recientes para quien llama.
    fn claim(&self, id: MailboxId, uids: impl Iterator<Item = u32>, uidnext: u32) -> Vec<u32> {
        let mut m = self.0.lock().expect("lock");
        let c = m.entry(id).or_insert(uidnext.saturating_sub(1));
        let floor = *c;
        let mut out = vec![];
        for u in uids {
            if u > floor {
                out.push(u);
                *c = (*c).max(u);
            }
        }
        out
    }
    /// Cuántos recientes hay sin reclamarlos (STATUS, EXAMINE).
    pub fn count(&self, id: MailboxId, uids: &[Uid], uidnext: u32) -> usize {
        let c = self.claimed(id, uidnext);
        uids.iter().filter(|u| u.0 > c).count()
    }
}

impl Selected {
    pub fn load(c: &Connection, mb: Mailbox, readonly: bool) -> Result<(Selected, Vec<u32>)> {
        let msgs: Vec<Msg> = queries::mailbox_entries(c, mb.id)?
            .into_iter()
            .map(Msg::from_entry)
            .collect();
        let s = Selected {
            id: mb.id,
            name: mb.name,
            readonly,
            uidvalidity: mb.uidvalidity,
            uidnext: mb.uidnext,
            modseq: mb.highestmodseq,
            msgs,
            recent: HashSet::new(),
            keywords: vec![],
        };
        let mut s = s;
        let mut kw = vec![];
        for m in &s.msgs {
            for f in m.flags.iter() {
                if let qm_types::Flag::Keyword(k) = f
                    && !kw.contains(k)
                {
                    kw.push(k.clone());
                }
            }
        }
        s.keywords = kw;
        let uids = s.msgs.iter().map(|m| m.uid).collect();
        Ok((s, uids))
    }

    /// Marca recientes al seleccionar (EXAMINE no reclama).
    pub fn init_recent(&mut self, tracker: &RecentTracker, uids: Vec<u32>) {
        if self.readonly {
            let c = tracker.claimed(self.id, self.uidnext);
            self.recent = uids.into_iter().filter(|u| *u > c).collect();
        } else {
            self.recent = tracker
                .claim(self.id, uids.into_iter(), self.uidnext)
                .into_iter()
                .collect();
        }
    }

    pub fn seq_of(&self, uid: u32) -> Option<usize> {
        self.msgs
            .binary_search_by_key(&uid, |m| m.uid)
            .ok()
            .map(|i| i + 1)
    }

    pub fn max_uid(&self) -> u32 {
        self.msgs.last().map(|m| m.uid).unwrap_or(0)
    }

    /// Lee lo necesario para ponerse al día (en un hilo de lectura).
    pub fn snapshot(
        c: &Connection,
        id: MailboxId,
        modseq: u64,
        known: usize,
        max_uid: u32,
    ) -> Result<Snapshot> {
        let mailbox = queries::mailbox(c, id)?;
        let Some(mb) = &mailbox else {
            return Ok(Snapshot {
                mailbox,
                changed: vec![],
                new: vec![],
                all: None,
            });
        };
        if mb.highestmodseq == modseq {
            return Ok(Snapshot {
                mailbox,
                changed: vec![],
                new: vec![],
                all: None,
            });
        }
        let changed: Vec<(Uid, FlagSet)> = queries::mailbox_flags(c, id, Some(modseq))?
            .into_iter()
            .filter(|(u, _)| u.0 <= max_uid)
            .collect();
        let new = queries::mailbox_entries_range(c, id, Uid(max_uid + 1), Uid(u32::MAX))?;
        let total = queries::mailbox_count(c, id)?;
        let all = (total != known + new.len())
            .then(|| queries::mailbox_uids(c, id))
            .transpose()?;
        Ok(Snapshot {
            mailbox,
            changed,
            new,
            all,
        })
    }

    /// Aplica lo leído y escribe las respuestas sin etiqueta. Con `allow_expunge = false` (durante FETCH, STORE y
    /// SEARCH por número de secuencia, RFC 3501 §7.4.1) no se aplica nada si hay borrados: queda para después.
    /// Devuelve `false` si la carpeta ya no existe.
    pub fn apply(
        &mut self,
        snap: Snapshot,
        allow_expunge: bool,
        tracker: &RecentTracker,
        out: &mut Vec<u8>,
    ) -> bool {
        let Some(mb) = snap.mailbox else {
            return false;
        };
        if mb.highestmodseq == self.modseq
            && snap.all.is_none()
            && snap.changed.is_empty()
            && snap.new.is_empty()
        {
            return true;
        }
        if snap.all.is_some() && !allow_expunge {
            return true;
        }
        if let Some(all) = &snap.all {
            let keep: HashSet<u32> = all.iter().map(|u| u.0).collect();
            for i in (0..self.msgs.len()).rev() {
                if !keep.contains(&self.msgs[i].uid) {
                    out.extend_from_slice(format!("* {} EXPUNGE\r\n", i + 1).as_bytes());
                    self.recent.remove(&self.msgs[i].uid);
                    self.msgs.remove(i);
                }
            }
        }
        let before = self.msgs.len();
        let max = self.max_uid();
        let mut new_uids = vec![];
        for e in snap.new {
            if e.uid.0 > max {
                self.announce(&e.flags, out);
                new_uids.push(e.uid.0);
                self.msgs.push(Msg::from_entry(e));
            }
        }
        for (uid, flags) in snap.changed {
            if let Some(seq) = self.seq_of(uid.0) {
                if self.msgs[seq - 1].flags != flags {
                    self.announce(&flags, out);
                }
                let m = &mut self.msgs[seq - 1];
                if m.flags != flags {
                    m.flags = flags;
                    out.extend_from_slice(
                        format!("* {seq} FETCH (FLAGS ({}))\r\n", self.flag_list(seq)).as_bytes(),
                    );
                }
            }
        }
        if self.msgs.len() != before || snap.all.is_some() {
            if !self.readonly {
                for u in tracker.claim(self.id, new_uids.iter().copied(), mb.uidnext) {
                    self.recent.insert(u);
                }
            }
            if self.msgs.len() != before {
                out.extend_from_slice(format!("* {} EXISTS\r\n", self.msgs.len()).as_bytes());
                out.extend_from_slice(format!("* {} RECENT\r\n", self.recent.len()).as_bytes());
            }
        }
        self.modseq = mb.highestmodseq;
        self.uidnext = mb.uidnext;
        true
    }

    pub fn flags_line(&self) -> String {
        let kw: String = self.keywords.iter().map(|k| format!(" {k}")).collect();
        format!("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft{kw})\r\n")
    }

    pub fn permanent_line(&self) -> String {
        if self.readonly {
            return "* OK [PERMANENTFLAGS ()] Solo lectura\r\n".into();
        }
        let kw: String = self.keywords.iter().map(|k| format!(" {k}")).collect();
        format!(
            "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft{kw} \\*)] Banderas permitidas\r\n"
        )
    }

    /// Anuncia (FLAGS y PERMANENTFLAGS) las palabras clave de `flags` que la sesión todavía no conoce.
    pub fn announce(&mut self, flags: &FlagSet, out: &mut Vec<u8>) {
        let mut added = false;
        for f in flags.iter() {
            if let qm_types::Flag::Keyword(k) = f
                && !self.keywords.contains(k)
            {
                self.keywords.push(k.clone());
                added = true;
            }
        }
        if added {
            out.extend_from_slice(self.flags_line().as_bytes());
            out.extend_from_slice(self.permanent_line().as_bytes());
        }
    }

    /// Banderas del mensaje `seq` en formato IMAP, con `\Recent` si corresponde.
    pub fn flag_list(&self, seq: usize) -> String {
        let m = &self.msgs[seq - 1];
        let mut parts: Vec<String> = m.flags.iter().map(|f| f.to_string()).collect();
        if self.recent.contains(&m.uid) {
            parts.push("\\Recent".into());
        }
        parts.join(" ")
    }
}
