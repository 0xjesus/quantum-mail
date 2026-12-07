//! Revisiones periódicas que levantan alertas: vencimiento del certificado y espacio en disco.
use std::path::Path;

/// Aviso si al certificado le quedan menos de `warn_days` días (o ya venció).
pub fn cert_problem(not_after: i64, now: i64, warn_days: i64) -> Option<String> {
    let left = not_after - now;
    if left <= 0 {
        return Some("el certificado TLS ya venció: los clientes rechazarán la conexión".into());
    }
    let days = left / 86_400;
    (left < warn_days * 86_400).then(|| {
        format!(
            "el certificado TLS vence en {days} días ({} horas): revise la renovación de certbot",
            left / 3600
        )
    })
}

/// Aviso si quedan menos de `min_free` bytes o menos de `min_percent` % libres.
pub fn disk_problem(
    path: &Path,
    free: u64,
    total: u64,
    min_free: u64,
    min_percent: u64,
) -> Option<String> {
    let pct = (free * 100).checked_div(total).unwrap_or(100);
    (free < min_free || pct < min_percent).then(|| {
        format!(
            "queda poco disco en {}: {} MB libres de {} MB ({pct} %)",
            path.display(),
            free / (1024 * 1024),
            total / (1024 * 1024)
        )
    })
}

/// (libres para usuarios, total) en bytes.
pub fn disk_space(path: &Path) -> std::io::Result<(u64, u64)> {
    let s = rustix::fs::statvfs(path)?;
    Ok((s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_about_a_certificate_close_to_expiry() {
        let now = 1_800_000_000;
        assert!(cert_problem(now + 30 * 86_400, now, 14).is_none());
        let m = cert_problem(now + 5 * 86_400 + 60, now, 14).unwrap();
        assert!(m.contains("vence en 5 días"), "{m}");
        assert!(
            cert_problem(now - 1, now, 14)
                .unwrap()
                .contains("ya venció")
        );
    }

    #[test]
    fn warns_about_low_disk() {
        let p = Path::new("/datos");
        let gb = 1024 * 1024 * 1024;
        assert!(disk_problem(p, 10 * gb, 24 * gb, gb, 10).is_none());
        assert!(
            disk_problem(p, gb / 2, 24 * gb, gb, 10)
                .unwrap()
                .contains("512 MB libres")
        );
        assert!(
            disk_problem(p, 2 * gb, 24 * gb, gb, 10)
                .unwrap()
                .contains("(8 %)")
        );
        let (free, total) = disk_space(Path::new(".")).unwrap();
        assert!(total > 0 && free <= total);
    }
}
