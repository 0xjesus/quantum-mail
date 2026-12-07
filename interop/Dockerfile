# Imagen de herramientas de interoperabilidad. Solo para pruebas locales y CI.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      postfix swaks libnet-ssleay-perl libio-socket-ssl-perl opendkim-tools dovecot-imapd isync python3 openssl ca-certificates curl netcat-openbsd procps \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 5000 -d /var/mail vmail && mkdir -p /var/mail && chown vmail:vmail /var/mail
COPY dovecot/dovecot.conf /etc/dovecot/dovecot.conf
COPY dovecot/users /etc/dovecot/users
COPY postfix/entrypoint.sh /usr/local/bin/postfix-entrypoint
RUN chmod +x /usr/local/bin/postfix-entrypoint
