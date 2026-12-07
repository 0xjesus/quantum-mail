use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashError {
    #[error("formato de hash no soportado")]
    Unsupported,
    #[error("hash mal formado")]
    Malformed,
}

/// Parámetros de argon2id para hashes nuevos (recomendación OWASP: 19 MiB, 2 pasadas, 1 hilo).
const M_COST: u32 = 19_456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const OUT_LEN: usize = 32;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Base64 con o sin relleno (los PHC no llevan relleno; LDAP sí).
fn b64(s: &str) -> Result<Vec<u8>, HashError> {
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s.trim_end_matches('=')))
        .map_err(|_| HashError::Malformed)
}

/// Esquema de un hash guardado (para diagnósticos y para decidir el verificador).
pub fn scheme_of(hash: &str) -> Option<&'static str> {
    if let Some(rest) = hash.strip_prefix('{') {
        let tag = rest.split_once('}')?.0.to_ascii_uppercase();
        return Some(match tag.as_str() {
            "SHA" => "ldap-sha",
            "SSHA" => "ldap-ssha",
            "SHA256" => "ldap-sha256",
            "SSHA256" => "ldap-ssha256",
            "SHA512" => "ldap-sha512",
            "SSHA512" => "ldap-ssha512",
            "MD5" => "ldap-md5",
            "SMD5" => "ldap-smd5",
            "CRYPT" => "ldap-crypt",
            "PLAIN" | "CLEAR" | "CLEARTEXT" => "ldap-plain",
            _ => return None,
        });
    }
    let id = hash.strip_prefix('$')?.split('$').next()?;
    Some(match id {
        "argon2id" => "argon2id",
        "argon2i" => "argon2i",
        "argon2d" => "argon2d",
        "2a" | "2b" | "2y" => "bcrypt",
        "1" => "md5-crypt",
        "5" => "sha256-crypt",
        "6" => "sha512-crypt",
        "scrypt" => "scrypt",
        "pbkdf2-sha256" => "pbkdf2-sha256",
        "pbkdf2-sha512" => "pbkdf2-sha512",
        _ => return None,
    })
}

/// Lee `k=v,k=v` de un PHC.
fn phc_params(s: &str) -> Result<Vec<(&str, u64)>, HashError> {
    s.split(',')
        .map(|kv| {
            let (k, v) = kv.split_once('=').ok_or(HashError::Malformed)?;
            Ok((k, v.parse::<u64>().map_err(|_| HashError::Malformed)?))
        })
        .collect()
}

fn param(ps: &[(&str, u64)], key: &str) -> Result<u64, HashError> {
    ps.iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .ok_or(HashError::Malformed)
}

fn verify_argon2(hash: &str, password: &str) -> Result<bool, HashError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    // $argon2id$v=19$m=..,t=..,p=..$salt$hash  (la versión puede faltar: 0x10)
    let parts: Vec<&str> = hash.split('$').collect();
    let (alg, rest) = match parts.as_slice() {
        ["", alg, rest @ ..] => (*alg, rest),
        _ => return Err(HashError::Malformed),
    };
    let algorithm = match alg {
        "argon2id" => Algorithm::Argon2id,
        "argon2i" => Algorithm::Argon2i,
        "argon2d" => Algorithm::Argon2d,
        _ => return Err(HashError::Unsupported),
    };
    let (version, params, salt, out) = match rest {
        [v, p, s, h] if v.starts_with("v=") => {
            let v = v[2..].parse::<u32>().map_err(|_| HashError::Malformed)?;
            (v, *p, *s, *h)
        }
        [p, s, h] => (0x10, *p, *s, *h),
        _ => return Err(HashError::Malformed),
    };
    let version = match version {
        0x13 => Version::V0x13,
        0x10 => Version::V0x10,
        _ => return Err(HashError::Malformed),
    };
    let ps = phc_params(params)?;
    let salt = b64(salt)?;
    let expected = b64(out)?;
    if expected.is_empty() || expected.len() > 1024 {
        return Err(HashError::Malformed);
    }
    let params = Params::new(
        param(&ps, "m")? as u32,
        param(&ps, "t")? as u32,
        param(&ps, "p")? as u32,
        Some(expected.len()),
    )
    .map_err(|_| HashError::Malformed)?;
    let mut got = vec![0u8; expected.len()];
    Argon2::new(algorithm, version, params)
        .hash_password_into(password.as_bytes(), &salt, &mut got)
        .map_err(|_| HashError::Malformed)?;
    Ok(ct_eq(&got, &expected))
}

fn verify_scrypt(hash: &str, password: &str) -> Result<bool, HashError> {
    let parts: Vec<&str> = hash.split('$').collect();
    let ["", "scrypt", params, salt, out] = parts.as_slice() else {
        return Err(HashError::Malformed);
    };
    let ps = phc_params(params)?;
    let (ln, r, p) = (param(&ps, "ln")?, param(&ps, "r")?, param(&ps, "p")?);
    let salt = b64(salt)?;
    let expected = b64(out)?;
    let params =
        scrypt::Params::new(ln as u8, r as u32, p as u32).map_err(|_| HashError::Malformed)?;
    let mut got = vec![0u8; expected.len()];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut got)
        .map_err(|_| HashError::Malformed)?;
    Ok(ct_eq(&got, &expected))
}

fn verify_pbkdf2(hash: &str, password: &str) -> Result<bool, HashError> {
    let parts: Vec<&str> = hash.split('$').collect();
    let ["", alg, params, salt, out] = parts.as_slice() else {
        return Err(HashError::Malformed);
    };
    let ps = phc_params(params)?;
    let rounds = param(&ps, "i")? as u32;
    let salt = b64(salt)?;
    let expected = b64(out)?;
    let mut got = vec![0u8; expected.len()];
    match *alg {
        "pbkdf2-sha256" => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, rounds, &mut got)
        }
        "pbkdf2-sha512" => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password.as_bytes(), &salt, rounds, &mut got)
        }
        _ => return Err(HashError::Unsupported),
    }
    Ok(ct_eq(&got, &expected))
}

fn verify_crypt(hash: &str, password: &str) -> Result<bool, HashError> {
    let got = pwhash::unix::crypt(password, hash).map_err(|_| HashError::Malformed)?;
    Ok(ct_eq(got.as_bytes(), hash.as_bytes()))
}

fn verify_ldap(scheme: &str, body: &str, password: &str) -> Result<bool, HashError> {
    use sha1::Digest;
    let pw = password.as_bytes();
    fn salted<D: sha1::Digest>(raw: &[u8], pw: &[u8], n: usize) -> Result<bool, HashError> {
        if raw.len() < n {
            return Err(HashError::Malformed);
        }
        let (digest, salt) = raw.split_at(n);
        let mut h = D::new();
        h.update(pw);
        h.update(salt);
        Ok(ct_eq(&h.finalize(), digest))
    }
    match scheme {
        "ldap-plain" => Ok(ct_eq(body.as_bytes(), pw)),
        "ldap-crypt" => verify_crypt(body, password),
        "ldap-sha" => Ok(ct_eq(&sha1::Sha1::digest(pw), &b64(body)?)),
        "ldap-sha256" => Ok(ct_eq(&sha2::Sha256::digest(pw), &b64(body)?)),
        "ldap-sha512" => Ok(ct_eq(&sha2::Sha512::digest(pw), &b64(body)?)),
        "ldap-md5" => Ok(ct_eq(&md5::Md5::digest(pw), &b64(body)?)),
        "ldap-ssha" => salted::<sha1::Sha1>(&b64(body)?, pw, 20),
        "ldap-ssha256" => salted::<sha2::Sha256>(&b64(body)?, pw, 32),
        "ldap-ssha512" => salted::<sha2::Sha512>(&b64(body)?, pw, 64),
        "ldap-smd5" => salted::<md5::Md5>(&b64(body)?, pw, 16),
        _ => Err(HashError::Unsupported),
    }
}

/// Verifica una contraseña contra un hash guardado en cualquier formato soportado.
pub fn verify_password(hash: &str, password: &str) -> Result<bool, HashError> {
    let scheme = scheme_of(hash).ok_or(HashError::Unsupported)?;
    match scheme {
        "argon2id" | "argon2i" | "argon2d" => verify_argon2(hash, password),
        "bcrypt" | "md5-crypt" | "sha256-crypt" | "sha512-crypt" => verify_crypt(hash, password),
        "scrypt" => verify_scrypt(hash, password),
        "pbkdf2-sha256" | "pbkdf2-sha512" => verify_pbkdf2(hash, password),
        s if s.starts_with("ldap-") => {
            let body = hash
                .split_once('}')
                .map(|x| x.1)
                .ok_or(HashError::Malformed)?;
            verify_ldap(s, body, password)
        }
        _ => Err(HashError::Unsupported),
    }
}

/// Hash nuevo en argon2id con los parámetros actuales.
pub fn hash_password(password: &str) -> String {
    use argon2::{Algorithm, Argon2, Params, Version};
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("fuente de azar del sistema");
    let params = Params::new(M_COST, T_COST, P_COST, Some(OUT_LEN)).expect("parámetros válidos");
    let mut out = [0u8; OUT_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .expect("argon2");
    format!(
        "$argon2id$v=19$m={M_COST},t={T_COST},p={P_COST}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(out)
    )
}

/// El hash no es argon2id con los parámetros actuales: conviene regrabarlo tras un login correcto.
pub fn needs_rehash(hash: &str) -> bool {
    !hash.starts_with(&format!("$argon2id$v=19$m={M_COST},t={T_COST},p={P_COST}$"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_hashes_are_argon2id_and_verify() {
        let h = hash_password("una clave");
        assert!(h.starts_with("$argon2id$"));
        assert_eq!(verify_password(&h, "una clave"), Ok(true));
        assert_eq!(verify_password(&h, "otra clave"), Ok(false));
        assert!(!needs_rehash(&h));
        assert_ne!(hash_password("una clave"), h, "sal aleatoria");
    }

    #[test]
    fn legacy_hashes_need_rehash() {
        assert!(needs_rehash("{SHA}w87vFk4/fupwCK/lWFAfbaZrw5o="));
        assert!(needs_rehash(
            "$2y$06$xKzEGC5fWymcZdDFOlHDG.d.DsV28DpH2I4SgLlzRR.EoxbQ1mACC"
        ));
        assert!(needs_rehash(
            "$argon2i$v=19$m=4096,t=3,p=2$c2FsdHNhbHRzYWx0NTY3OA$Wsz2GAeHRmSySrkAcMuwSntwEuhUKnGxV2pkCe9nGmQ"
        ));
    }

    #[test]
    fn unknown_or_broken_formats_are_errors_not_matches() {
        assert_eq!(
            verify_password("texto-plano-sin-prefijo", "texto-plano-sin-prefijo"),
            Err(HashError::Unsupported)
        );
        assert_eq!(
            verify_password("{SHA}no-es-base64!!", "x"),
            Err(HashError::Malformed)
        );
        assert_eq!(
            verify_password("$argon2id$v=19$roto", "x"),
            Err(HashError::Malformed)
        );
        assert_eq!(verify_password("", ""), Err(HashError::Unsupported));
    }
}
