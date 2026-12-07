//! DNS de prueba para el entorno de interoperabilidad: `qm-test-dns <zona.toml> <ip:puerto>`.
#![forbid(unsafe_code)]

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(zone), Some(addr)) = (args.get(1), args.get(2)) else {
        eprintln!("uso: qm-test-dns <zona.toml> <ip:puerto>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(zone).unwrap_or_else(|e| {
        eprintln!("{zone}: {e}");
        std::process::exit(1)
    });
    let z = qm_testkit::dns::Zone::from_toml(&text).unwrap_or_else(|e| {
        eprintln!("{zone}: {e}");
        std::process::exit(1)
    });
    let addr = addr.parse().expect("dirección ip:puerto");
    let dns = qm_testkit::dns::TestDns::start(z, addr)
        .await
        .expect("no se pudo escuchar");
    eprintln!("dns de prueba en {}", dns.addr);
    std::future::pending::<()>().await;
}
