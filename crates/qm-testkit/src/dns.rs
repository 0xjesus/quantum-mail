//! Servidor DNS autoritativo mínimo en memoria (UDP y TCP) para pruebas sin red.
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, SRV, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Clone)]
pub enum Rec {
    Txt(String),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Mx(u16, String),
    Ptr(String),
    Cname(String),
    /// Prioridad, peso, puerto, destino.
    Srv(u16, u16, u16, String),
}

/// Zona: registros por nombre. Los nombres sin registros responden NXDOMAIN;
/// los marcados con `servfail` responden SERVFAIL (para probar errores temporales).
#[derive(Debug, Clone, Default)]
pub struct Zone {
    pub records: HashMap<String, Vec<Rec>>,
    pub servfail: HashSet<String>,
}

fn norm(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl Zone {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, name: &str, r: Rec) -> &mut Self {
        self.records.entry(norm(name)).or_default().push(r);
        self
    }
    pub fn txt(&mut self, name: &str, v: &str) -> &mut Self {
        self.add(name, Rec::Txt(v.into()))
    }
    pub fn a(&mut self, name: &str, ip: Ipv4Addr) -> &mut Self {
        self.add(name, Rec::A(ip))
    }
    pub fn mx(&mut self, name: &str, pref: u16, host: &str) -> &mut Self {
        self.add(name, Rec::Mx(pref, host.into()))
    }
    /// PTR para una IP (arma el nombre in-addr.arpa / ip6.arpa).
    pub fn ptr(&mut self, ip: IpAddr, host: &str) -> &mut Self {
        self.add(&reverse_name(ip), Rec::Ptr(host.into()))
    }
    pub fn fail(&mut self, name: &str) -> &mut Self {
        self.servfail.insert(norm(name));
        self
    }
    /// Lee una zona TOML: `[[record]] name = "..", type = "TXT", value = ".."`.
    pub fn from_toml(s: &str) -> Result<Zone, String> {
        #[derive(serde::Deserialize)]
        struct File {
            #[serde(default)]
            record: Vec<Entry>,
            #[serde(default)]
            servfail: Vec<String>,
        }
        #[derive(serde::Deserialize)]
        struct Entry {
            name: String,
            #[serde(rename = "type")]
            kind: String,
            value: String,
        }
        let f: File = toml::from_str(s).map_err(|e| e.to_string())?;
        let mut z = Zone::new();
        for e in f.record {
            let bad = || format!("valor inválido para {} {}: {}", e.name, e.kind, e.value);
            let r = match e.kind.to_ascii_uppercase().as_str() {
                "TXT" => Rec::Txt(e.value.clone()),
                "A" => Rec::A(e.value.parse().map_err(|_| bad())?),
                "AAAA" => Rec::Aaaa(e.value.parse().map_err(|_| bad())?),
                "MX" => {
                    let (p, h) = e.value.split_once(' ').ok_or_else(bad)?;
                    Rec::Mx(p.parse().map_err(|_| bad())?, h.trim().into())
                }
                "PTR" => Rec::Ptr(e.value.clone()),
                "CNAME" => Rec::Cname(e.value.clone()),
                "SRV" => {
                    let p: Vec<&str> = e.value.split_whitespace().collect();
                    let [a, b, c, d] = p[..] else {
                        return Err(bad());
                    };
                    Rec::Srv(
                        a.parse().map_err(|_| bad())?,
                        b.parse().map_err(|_| bad())?,
                        c.parse().map_err(|_| bad())?,
                        d.into(),
                    )
                }
                other => return Err(format!("tipo no soportado: {other}")),
            };
            z.add(&e.name, r);
        }
        for n in f.servfail {
            z.fail(&n);
        }
        Ok(z)
    }

    fn answer(&self, q: &str, t: RecordType) -> Result<Vec<Record>, ResponseCode> {
        let key = norm(q);
        if self.servfail.contains(&key) {
            return Err(ResponseCode::ServFail);
        }
        let Some(recs) = self.records.get(&key) else {
            return Err(ResponseCode::NXDomain);
        };
        let name = Name::from_ascii(format!("{key}.")).map_err(|_| ResponseCode::FormErr)?;
        let fq = |h: &str| {
            Name::from_ascii(format!("{}.", h.trim_end_matches('.')))
                .map_err(|_| ResponseCode::ServFail)
        };
        let mut out = Vec::new();
        for r in recs {
            let data = match (r, t) {
                (Rec::Txt(v), RecordType::TXT) => {
                    // Cadenas de máximo 255 bytes, como exige el formato.
                    RData::TXT(
                        TXT::try_new(v.as_bytes().chunks(255).map(|c| c.to_vec()))
                            .map_err(|_| ResponseCode::ServFail)?,
                    )
                }
                (Rec::A(ip), RecordType::A) => RData::A(A(*ip)),
                (Rec::Aaaa(ip), RecordType::AAAA) => RData::AAAA(AAAA(*ip)),
                (Rec::Mx(p, h), RecordType::MX) => RData::MX(MX::new(*p, fq(h)?)),
                (Rec::Ptr(h), RecordType::PTR) => RData::PTR(PTR(fq(h)?)),
                (Rec::Srv(p, w, port, h), RecordType::SRV) => {
                    RData::SRV(SRV::new(*p, *w, *port, fq(h)?))
                }
                (Rec::Cname(h), _) => RData::CNAME(CNAME(fq(h)?)),
                _ => continue,
            };
            out.push(Record::from_rdata(name.clone(), 60, data));
        }
        Ok(out)
    }

    fn respond(&self, query: &[u8]) -> Option<Vec<u8>> {
        let req = Message::from_vec(query).ok()?;
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.metadata.authoritative = true;
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        let q = req.queries.first()?.clone();
        match self.answer(&q.name().to_ascii(), q.query_type()) {
            Ok(rs) => {
                resp.add_answers(rs);
            }
            Err(code) => resp.metadata.response_code = code,
        }
        resp.add_query(q);
        resp.to_vec().ok()
    }
}

pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// Servidor en marcha. Se detiene al soltarlo.
pub struct TestDns {
    pub addr: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestDns {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl TestDns {
    /// Escucha en `addr` (puerto 0 = uno libre) por UDP y TCP en el mismo puerto.
    pub async fn start(zone: Zone, addr: SocketAddr) -> std::io::Result<TestDns> {
        let zone = Arc::new(zone);
        // Mismo puerto para UDP y TCP: si el de TCP está ocupado, se reintenta con otro.
        let (udp, tcp) = {
            let mut tries = 0;
            loop {
                let udp = UdpSocket::bind(addr).await?;
                let a = udp.local_addr()?;
                match TcpListener::bind(a).await {
                    Ok(tcp) => break (udp, tcp),
                    Err(e) if addr.port() == 0 && tries < 20 => {
                        tries += 1;
                        let _ = e;
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let local = udp.local_addr()?;
        let z = zone.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                if let Some(mut out) = z.respond(&buf[..n]) {
                    if out.len() > 512 {
                        // Demasiado grande para UDP sin EDNS: respuesta truncada (el cliente reintenta por TCP).
                        if let Ok(m) = Message::from_vec(&out) {
                            out = m.truncate().to_vec().unwrap_or_default();
                        }
                    }
                    let _ = udp.send_to(&out, peer).await;
                }
            }
        });
        let z = zone.clone();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                let z = z.clone();
                tokio::spawn(async move {
                    while let Ok(len) = s.read_u16().await {
                        let mut buf = vec![0u8; len as usize];
                        if s.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        let Some(out) = z.respond(&buf) else { break };
                        if s.write_u16(out.len() as u16).await.is_err()
                            || s.write_all(&out).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        Ok(TestDns {
            addr: local,
            tasks: vec![udp_task, tcp_task],
        })
    }
}
