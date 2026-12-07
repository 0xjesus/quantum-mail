# API HTTP y MCP de quantum-mail

El servidor escucha solo en loopback (`[http] listen = ["127.0.0.1:<puerto>"]`). nginx pone TLS delante. Todo, menos
`/healthz`, pide `Authorization: Bearer qm_…`. Si una IP manda 10 tokens inválidos en 10 minutos, queda bloqueada 15
minutos (responde 429).

## Tokens

El primer token de administración se crea con el servidor detenido, porque la base tiene candado:

```sh
quantum-mail admin --data /var/lib/quantum-mail token create --scopes admin,metrics --label ops
```

Los demás se crean y revocan por la API (`POST /api/v1/admin/tokens`, `DELETE /api/v1/admin/tokens/<id>`). El token se
muestra una sola vez y en la base solo queda su SHA-256.

| Permiso | Qué deja hacer |
|---|---|
| `read` | Ver perfil, carpetas, buscar, leer, adjuntos, hilos, borradores, alias y estado de entrega |
| `draft` | Crear, cambiar y borrar borradores |
| `organize` | Mover, cambiar banderas y etiquetas, borrar (a Deleted Items; definitivo solo desde ahí) |
| `send` | Enviar, y confirmar envíos pendientes |
| `send_confirm` | Pedir un envío que queda pendiente hasta que alguien con `send` lo confirme |
| `aliases` | Crear y borrar alias propios en los dominios del servidor |
| `admin` | API de administración (no lee correo) |
| `metrics` | `GET /metrics` |

Los permisos de correo necesitan cuenta (`--account`). Un token sin cuenta solo sirve para `admin` y `metrics`.

## Correo transaccional

El token es de la cuenta remitente (por ejemplo `pedidos@tienda.example`) con permiso `send`:

```sh
curl -s https://mail.example.com/api/v1/tools/send_message \
  -H "Authorization: Bearer $QM_TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":["cliente@example.net"],"subject":"Tu pedido 1042","text":"…","html":"<p>…</p>",
       "attachments":[{"filename":"recibo.pdf","content_type":"application/pdf","content_base64":"…"}]}'
```

- Respuesta: `{"sent": true, "message_id": "…", "queue_ids": […]}`. La copia queda en `Sent Items`.
- El estado de entrega se consulta con `delivery_status`: la respuesta del relevo por destinatario.
- `from` solo acepta la cuenta del token o sus alias.
- SMTP 465 con contraseña de aplicación también sirve.

## MCP

- Ruta: `POST /mcp`, JSON-RPC 2.0 con respuesta JSON (sin SSE).
- Versiones del protocolo: 2025-06-18, 2025-03-26 y 2024-11-05.
- `tools/list` muestra solo las herramientas que permite el token.

Herramientas:

| Herramienta | Qué hace |
|---|---|
| `get_profile` | Datos de la cuenta |
| `list_folders` | Carpetas de la cuenta |
| `search_messages` | Búsqueda |
| `read_message` | Lee un mensaje |
| `get_thread` | Hilo de un mensaje |
| `get_attachment` | Adjunto de un mensaje |
| `create_draft`, `update_draft`, `list_drafts`, `delete_draft` | Borradores |
| `send_draft`, `send_message` | Envío |
| `list_pending_sends`, `confirm_send`, `cancel_send` | Envíos que esperan confirmación |
| `move_message`, `set_flags`, `delete_message` | Organizar |
| `list_aliases`, `create_alias`, `delete_alias` | Alias |
| `delivery_status` | Estado de entrega |

Los ids de mensaje tienen la forma `<id de carpeta>.<uid>`. Las mismas herramientas están por REST en
`POST /api/v1/tools/<nombre>`, y su lista en `GET /api/v1/tools`.

## Administración (`/api/v1/admin`, permiso `admin`)

| Recurso | Rutas |
|---|---|
| Estado | `GET /status` |
| Dominios | `GET/POST /domains`, `DELETE /domains/<d>` |
| Cuentas | `GET/POST /accounts`, `DELETE /accounts/<a>`, `POST /accounts/<a>/password` |
| Alias | `GET/POST /aliases`, `DELETE /aliases/<a>` |
| Tokens | `GET/POST /tokens`, `DELETE /tokens/<id>` |
| Cola | `GET /queue` |
| Entregas | `GET /deliveries?limit=N` |
| Alertas | `GET /alerts` |
| Envíos pendientes | `GET /outbox`, `POST /outbox/<id>/confirm` |

## Métricas y alertas

- `GET /metrics` responde en formato Prometheus: SMTP aceptados y rechazados, envíos, fallos de autenticación,
  sesiones, entregas por ruta y resultado, alertas, cola, índice, memoria y tiempo encendido.
- Las alertas llegan como correo al buzón de `[alerts] notify`: relevo caído (3 sesiones fallidas seguidas), credencial
  del relevo rechazada, cola atorada, certificado que vence en menos de 14 días y disco bajo. Cada una se repite como
  mucho una vez por hora.
