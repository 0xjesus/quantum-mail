# Migración desde el servidor anterior

Herramienta: `quantum-mail migrate --config <archivo> <subcomando>`. El origen se describe en la sección `[mirror]` de la
configuración. Del origen solo se lee, salvo `export`, que solo agrega mensajes.

| Subcomando | Qué hace | Servidor quantum-mail |
|---|---|---|
| `import-config <inventario.json>` | Dominios, alias de dominio, cuentas con su hash de contraseña, cuotas, alias, reenvíos, llaves DKIM, relevos y rutas. Valida todo antes de escribir. Repetible. | detenido |
| `mirror` | Una pasada del espejo: carpetas (con uso especial y suscripción), mensajes nuevos con banderas y fecha interna, cambios de banderas y borrados. Repetible y sin duplicados. | detenido |
| (automático) | Con `[mirror] interval_secs > 0`, el servidor mismo espeja cada N segundos. Si falla, alerta al buzón de avisos. | en marcha |
| `verify [--json]` | Por carpeta: número de mensajes, SHA-256 de cada cuerpo, banderas y fecha interna. Sale con 1 si hay diferencias. | en marcha o detenido |
| `export [--dry-run]` | Vuelta atrás: copia al origen lo que llegó aquí y no vino de allá. No borra nada allá. Repetible. | en marcha o detenido |

## Sección `[mirror]`

```toml
[mirror]
host = "127.0.0.1"                 # el servidor anterior publica 993 en esta máquina
port = 993
tls = "implicit"                   # "none" solo en pruebas locales
server_name = "mail.midominio.example"       # nombre del certificado si host es una IP
# ca_file = "..."                  # sin esto, las CA del sistema
master_user = "admin@midominio.example"      # suplantación: AUTHENTICATE PLAIN con identidad de autorización
master_password_file = "/etc/quantum-mail/espejo.clave"
master_mode = "authzid"            # o "star" (usuario*maestro, como Dovecot)
# passwords_file = "..."           # alternativa: cuenta<TAB>contraseña por línea
# accounts = ["sofia@midominio.example"]     # vacío = todas las cuentas de usuario locales
interval_secs = 60
```

## Inventario (`inventario.json`, nunca en el repositorio)

```json
{
  "domains": [{"name": "midominio.example"}, {"name": "segundo.example", "aliases": ["inbox.segundo.example"]}],
  "accounts": [
    {"address": "sofia@midominio.example", "password_hash": "$argon2id$v=19$...", "quota": 2147483648,
     "aliases": ["postmaster@midominio.example"], "forward": {"to": ["sofia.personal@example.net"], "keep_copy": true}},
    {"address": "admin@midominio.example", "admin": true, "password_hash": "..."}
  ],
  "dkim": [{"domain": "midominio.example", "selector": "s1-ed25519", "private_key_pem": "-----BEGIN PRIVATE KEY-----..."}],
  "relays": [{"name": "proveedor", "host": "smtp.relevo.example", "port": 2525, "tls": "starttls",
              "user": "...", "password": "..."}],
  "routes": [{"domain": "segundo.example", "relay": "proveedor-segundo"}, {"domain": "*", "relay": "proveedor"}]
}
```

- Hashes aceptados: argon2 (i, d, id), bcrypt, scrypt, PBKDF2, SHA-crypt (`$5$`, `$6$`), MD5-crypt y los formatos de
  LDAP (`{SSHA512}` y afines). Un formato desconocido detiene la importación antes de escribir: nadie queda sin acceso
  a medias. Al primer inicio de sesión correcto, el hash se regraba en argon2id.
- Llaves DKIM: PEM PKCS#8 (ed25519 y RSA). Se guardan cifradas con la llave maestra.
- Contraseñas de relevo: se guardan cifradas con la llave maestra.

## Desde Stalwart (probado con la versión 0.16)

- **La suplantación no sirve.** Stalwart acepta `AUTHENTICATE PLAIN` con identidad de autorización, pero abre el buzón
  **del administrador**, no el de la cuenta pedida. La verificación daría «paridad» comparando vacío con vacío. Usa
  `passwords_file` y, antes de fiarte, cuenta los mensajes entrando con la contraseña de cada cuenta.
- Su API de administración enmascara los hashes de contraseña y las llaves DKIM privadas (`"****"`): no se pueden
  importar. Fija las contraseñas con `quantum-mail admin account passwd --password-stdin` y genera llaves DKIM nuevas
  (o deja que firme tu relevo de salida).
- Los filtros Sieve por buzón no se migran: quantum-mail no tiene Sieve. Revísalos y tradúcelos a mano.

## Corte en el mismo servidor

`deploy/corte-stalwart.sh` hace el corte de un Stalwart en Docker (compose) a quantum-mail en la misma máquina, con
vuelta atrás. Lee sus datos de `corte.env` (ver `deploy/corte.env.ejemplo`). Pasos:

1. `preparar`: instala quantum-mail detenido, importa el inventario y fija las contraseñas. Repetible.
2. `espejo`: una pasada del espejo y la verificación completa. Repítelo hasta tener dos paridades totales seguidas.
3. `cortar`: Stalwart deja de escuchar en internet (solo `127.0.0.1:1994`), última pasada y verificación; si no hay
   paridad total se detiene sin cortar. Si la hay, quantum-mail toma 25/465/993, Stalwart se detiene sin borrar sus
   volúmenes y se guarda un respaldo de ellos.
4. `web`: el sitio nginx del hostname pasa a la API y el MCP de quantum-mail.
5. `volver`: vuelta atrás. Stalwart vuelve a 25/465/993 y recibe por IMAP lo que llegó a quantum-mail después del corte.

Todo el procedimiento se ensaya en contenedores, con datos sintéticos y un servidor anterior Dovecot, con
`scripts/ensayo-corte.sh`.
