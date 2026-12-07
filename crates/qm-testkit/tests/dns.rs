use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use qm_testkit::dns::{TestDns, Zone};
use std::net::{IpAddr, Ipv4Addr};

fn resolver(dns: &TestDns) -> TokioResolver {
    let mut ns = NameServerConfig::udp_and_tcp(dns.addr.ip());
    for c in &mut ns.connections {
        c.port = dns.addr.port();
    }
    let cfg = ResolverConfig::from_parts(None, vec![], vec![ns]);
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.attempts = 1;
    opts.timeout = std::time::Duration::from_secs(2);
    TokioResolver::builder_with_config(cfg, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .unwrap()
}

#[tokio::test]
async fn answers_txt_a_mx_ptr_and_nxdomain() {
    let mut z = Zone::new();
    z.txt("midominio.example", "v=spf1 ip4:10.0.0.1 -all")
        .a("mail.midominio.example", Ipv4Addr::new(10, 0, 0, 1))
        .mx("midominio.example", 10, "mail.midominio.example")
        .ptr(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "mail.midominio.example",
        );
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let r = resolver(&dns);
    let txt = r.txt_lookup("midominio.example.").await.unwrap();
    let v: Vec<String> = txt.answers().iter().map(|a| a.data.to_string()).collect();
    assert_eq!(v, vec!["v=spf1 ip4:10.0.0.1 -all"]);
    let a = r.ipv4_lookup("mail.midominio.example.").await.unwrap();
    assert_eq!(a.answers().len(), 1);
    let mx = r.mx_lookup("MIDOMINIO.example.").await.unwrap();
    assert_eq!(mx.answers().len(), 1);
    let ptr = r
        .reverse_lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .await
        .unwrap();
    assert_eq!(ptr.answers().len(), 1);
    assert!(r.txt_lookup("nada.midominio.example.").await.is_err());
}

#[tokio::test]
async fn long_txt_records_are_split_and_served_over_tcp() {
    let key = format!("v=DKIM1; k=rsa; p={}", "A".repeat(1200));
    let mut z = Zone::new();
    z.txt("sel._domainkey.midominio.example", &key);
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let r = resolver(&dns);
    let txt = r
        .txt_lookup("sel._domainkey.midominio.example.")
        .await
        .unwrap();
    let joined: String = txt.answers().iter().map(|a| a.data.to_string()).collect();
    assert_eq!(joined, key);
}

#[test]
fn reverse_names() {
    assert_eq!(
        qm_testkit::dns::reverse_name("10.0.0.1".parse().unwrap()),
        "1.0.0.10.in-addr.arpa"
    );
    assert!(
        qm_testkit::dns::reverse_name("2001:db8::1".parse().unwrap())
            .ends_with(".8.b.d.0.1.0.0.2.ip6.arpa")
    );
}

#[test]
fn zone_from_toml() {
    let z = Zone::from_toml(
        r#"
        [[record]]
        name = "midominio.example"
        type = "TXT"
        value = "v=spf1 -all"
        [[record]]
        name = "mail.midominio.example"
        type = "A"
        value = "10.0.0.1"
        [[record]]
        name = "midominio.example"
        type = "MX"
        value = "10 mail.midominio.example"
        "#,
    )
    .unwrap();
    assert_eq!(z.records["midominio.example"].len(), 2);
    assert!(Zone::from_toml("[[record]]\nname='x'\ntype='BAD'\nvalue='y'").is_err());
}
