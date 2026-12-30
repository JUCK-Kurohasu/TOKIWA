> 🌐 [日本語](Sensors) · [English](Sensors-en) · [中文](Sensors-zh) · **Español**

# Conexión de sensores

El servidor de TOKIWA no sale a recopilar datos por sí mismo: analiza los **eventos que le envían los sensores**.
Hay 3 tipos de sensores, que pueden combinarse.

| Sensor | Qué ve | Uso recomendado |
|---|---|---|
| **TOKIWA Gate** | La solicitud HTTP completa (**incluido el cuerpo**) y el estado de la respuesta | Protección de aplicaciones web y API. Gate también ejecuta los bloqueos y los señuelos |
| **TOKIWA Agent** | Puertos en escucha y conexiones del host, logs JSON de nginx / Caddy, Suricata, Zeek | Supervisión de servidores, ingesta de logs existentes |
| **API de ingesta (directa)** | Lo que usted envíe (por ejemplo, los prompts de una aplicación LLM) | Integraciones propias |

## Tokens de API

Los sensores no se autentican con el inicio de sesión de un usuario, sino con un **token de API**.

```bash
cd backend
uv run tokiwa token create gate-1 --scope ingest --scope gate   # para Gate: añada el ámbito gate explícitamente
uv run tokiwa token create agent-web01            # ámbito por defecto: solo ingest
```

| Ámbito | Qué permite |
|---|---|
| `ingest` | Enviar eventos (`POST /api/v1/ingest/events`) |
| `gate` | Obtener la política de Gate (`GET /api/v1/gate/policy`) |
| `read` | Reservado (en v0.1 todavía no hay ninguna API que use este ámbito) |
| `metrics` | Solo `GET /api/v1/metrics` (métricas de automonitorización en formato Prometheus). Lo crea un administrador y se usa solo para monitorización (manténgalo separado de los tokens de sensores) |

- El token (`tkw_...`) se muestra **una sola vez, al crearlo**. En la base de datos solo se guarda su hash.
- También pueden crearse y revocarse en **Settings → API tokens** (Configuración → Tokens de API) de la interfaz web (solo administradores).
- Si se pasa como argumento de línea de comandos, otros usuarios pueden verlo con `ps`; páselo **mediante una variable de entorno o un archivo**.
- `--sensor-id` / `--dataset` **vinculan** un token a IDs de sensor y datasets concretos (sin restricción si se omiten).
  Si un token vinculado envía un dataset fuera de su lista, se rechaza el lote entero con 403; si declara otro ID de sensor,
  se sustituye por uno permitido. Se recomienda vincular los tokens de los sensores que no son Gate
  (p. ej. `--sensor-id web01 --dataset nginx.access --dataset 'host.*'`).
- `--allowed-cidr` (repetible) restringe las **direcciones de cliente** que pueden usar el token (p. ej. `--allowed-cidr 10.0.4.0/24`); las peticiones desde otras reciben 403. El cliente es el par que ve el servidor; detrás de un proxy inverso, el proxy (solo es el cliente de `X-Forwarded-For` cuando `FORWARDED_ALLOW_IPS` confía en ese proxy). Así un token robado no sirve desde otro lugar. La última dirección aceptada aparece en **Ajustes → Tokens de API** y en `tokiwa token list`.
- El servidor registra en cada evento el token que lo entregó, en las etiquetas `ingest.token` / `ingest.token_id`. Los datos
  propios de Gate (`gate.*` / `deception.*`) enviados por un token sin el ámbito `gate` se etiquetan `ingest.trust=low`. Cuando esa es toda la evidencia, **no se propone ninguna respuesta automática** ([Respuesta](Response-es)).
  Para que eventos falsificados no hagan bloquear una IP inocente, ponga las IP de socios, CDN y de salida propias en `response.protected_cidrs`.
- El servidor vigila el comportamiento de cada token y emite `sensor.token_anomaly` cuando un token envía mucho más de lo habitual, un dataset que nunca envió o un ID de sensor nuevo (sin IP de origen; ajustes `detection.token_monitor_*`, ver [Configuración](Configuration-es)).

## TOKIWA Gate (sensor de tipo proxy inverso)

Es un proxy inverso que se coloca delante de la aplicación web que desea proteger. Captura incluso el cuerpo de las solicitudes, que no aparece en los logs de acceso,
y aplica al instante las políticas que distribuye el servidor (bloqueo, limitación de tasa, tarpit, señuelos).

```
Cliente ──▶ Gate (:8080) ──▶ Aplicación protegida
              │ envío de eventos / obtención de políticas (cada 5 s por defecto)
              ▼
         TOKIWA Server (:8788)
```

### Arranque

```bash
cd backend
export TOKIWA_GATE__INGEST_TOKEN=tkw_...          # O bien --token-file <path>
uv run tokiwa gate run --upstream http://127.0.0.1:3000 --listen 0.0.0.0:8080 --server http://127.0.0.1:8788
```

A continuación, cambie el destino del DNS o del balanceador de carga para que los usuarios accedan a través de Gate (:8080).

### Ajustes principales

El orden de prioridad de los ajustes es "flag de la CLI > variables de entorno `TOKIWA_GATE__*` > `tokiwa.yaml` > valor por defecto".

| Ajuste | CLI | Por defecto | Descripción |
|---|---|---|---|
| upstream | `--upstream` | `http://127.0.0.1:3000` | Destino del reenvío. También admite un prefijo de ruta (`http://app/base`) |
| listen | `--listen host:port` | `0.0.0.0:8080` | Dirección de escucha |
| server_url | `--server` | `http://127.0.0.1:8788` | Servidor de TOKIWA |
| server_ca_file | `--server-ca-file` | Ninguno | PEM de la CA que emitió el certificado del servidor. Se confía solo en ella **en lugar de** en la lista de CA públicas. Gate no lee la variable de entorno `SSL_CERT_FILE`, así que indíquelo al conectar por `https://` con un servidor que usa una CA interna o un certificado autofirmado. Si el archivo no se puede leer, se niega a iniciar |
| verify_tls | `--verify-tls/--no-verify-tls` | true | Verifica el certificado del servidor (igual que `agent.verify_tls`). false solo para pruebas |
| server_client_cert / server_client_key | `--server-client-cert` / `--server-client-key` | Ninguno | Certificado de cliente para un servidor / proxy que exige TLS mutuo (`key` puede omitirse si la clave está en el mismo PEM) |
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | Ninguno | Fija la clave de firma de políticas del servidor (clave pública). Si se define, se rechazan las políticas sin firma, con otra clave o manipuladas (tanto las obtenidas como el archivo guardado) y se sigue usando la última política correcta. Si no se define, no se verifica nada y se aceptan (el estado muestra `unverified` y se avisa al iniciar). Cómo obtenerla: "Firma de la política" más abajo |
| allow_insecure_server | `--allow-insecure-server` | false | Si `server_url` es `http://` en texto plano hacia una dirección que no es loopback (o `verify_tls=false`), se avisa al iniciar (el token viaja en texto plano y cualquiera en el trayecto puede suplantar al servidor). Con `TOKIWA_STRICT_CONFIG=1` se niega a iniciar. Si el trayecto es privado, como una red interna de docker o una VPN, póngalo en true para silenciarlo (los compose de deploy / lab incluidos lo ponen en true) |
| ingest_token | `--token-file` (evite `--token`: se ve en `ps`) | Ninguno | Requiere los ámbitos `ingest` y `gate`. También sirve la variable de entorno `TOKIWA_GATE__INGEST_TOKEN` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | Número de bytes iniciales del cuerpo de la solicitud que se capturan (0 = no capturar) |
| capture_field_chars | (variable de entorno / YAML) | 8192 | Número de caracteres iniciales que se conservan, tras el enmascarado, en rutas, consultas y valores de encabezados. Es independiente de `llm.redaction.max_field_chars` |
| capture_tail_chars | (variable de entorno / YAML) | 4096 | Número de caracteres finales que se conservan además del principio, para lo anterior y para el cuerpo (bytes en el cuerpo). 0 conserva solo el principio. Manténgalo igual que `detection.web.max_inspect_chars` / `inspect_tail_chars` del servidor. El almacenamiento solo aumenta con solicitudes de valores largos |
| capture_omit_fields | (variable de entorno / YAML) | `[]` | Lista de nombres de los campos cuyo valor no se guarda (nombres, teléfonos, etc.: `TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel"]'`). Los eventos que perdieron un valor llevan la etiqueta `gate:fields_omitted` y el label `gate.omitted_fields` (solo los nombres configurados). Los límites están en [Tratamiento de datos](Data-Handling-es) |
| credential_ref_key | (variable de entorno / YAML) | ninguno | Clave para evaluar por separado, según su credencial, a los usuarios que comparten una IP (`TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`). Los eventos llevan el label `gate.credential_ref` (solo el tipo y una referencia de 16 dígitos). La huella de la clave aparece como `credential_ref_key` en `/__tokiwa/health`, para comparar los Gate situados delante de un mismo sitio. Cómo crear la clave y las advertencias: [Referencia de configuración](Configuration-es) |
| credential_ref_cookies | (variable de entorno / YAML) | `[]` | Más nombres de cookies de sesión para esta función |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | Intervalo de obtención de la política (±10 % de variación; mínimo 0.5). **El límite superior del retraso hasta que un bloqueo aprobado surte efecto es aproximadamente «este valor × 1.1»**. Acortarlo aumenta la carga del servidor. El servidor lee el mismo `TOKIWA_GATE__POLICY_REFRESH_SECONDS` para decidir cuándo un Gate ha dejado de responder (12 × este valor, mínimo 120 s), así que al alargarlo defina el mismo valor también en el servidor. Véase [Respuesta](Response-es) |
| trust_forwarded_for | `--trust-forwarded-for` | false | Obtiene la IP de origen de `X-Forwarded-For` (solo de pares en `trusted_proxies`; se lee de derecha a izquierda saltando los proxies de confianza) |
| max_request_headers | — (`TOKIWA_GATE__MAX_REQUEST_HEADERS`) | 100 | Las solicitudes con más líneas de encabezado reciben 431 en lugar de reenviarse (0 = sin límite) |
| max_request_header_bytes | — (`TOKIWA_GATE__MAX_REQUEST_HEADER_BYTES`) | 65536 (64 KiB) | Las solicitudes cuyos encabezados superan este tamaño total (nombres, valores y 4 bytes por línea) reciben 431 en lugar de reenviarse (0 = sin límite). Súbalo si se rechazan solicitudes legítimas con cookies grandes |
| forward_client_headers | — (`TOKIWA_GATE__FORWARD_CLIENT_HEADERS`) | `[]` | Encabezados que normalmente se eliminan (ver abajo) y que se pasan sin cambios al upstream |
| protected_paths | — (`TOKIWA_GATE__PROTECTED_PATHS`) | `[]` | Archivos reales del upstream que nunca deben servirse (un `/.env` o `/.git/` real, etc.). Una ruta exacta o un prefijo que termina en `*` (`["/.env", "/.git/*"]`). Gate responde **404** por sí mismo a la solicitud coincidente y a sus variantes de escritura, y nunca la reenvía al upstream. Es independiente de la política del servidor (funciona aunque el servidor no sea accesible). Una entrada que coincida con todo el sitio, como `/` o `/*`, se avisa y se ignora (con `TOKIWA_STRICT_CONFIG=1` se rechaza el arranque) |
| not_found_status / not_found_body_file / not_found_content_type / not_found_headers | — (`TOKIWA_GATE__NOT_FOUND_STATUS` / `_BODY_FILE` / `_CONTENT_TYPE` / `_HEADERS`) | `404` / sin definir / sin definir / `{}` | Usted decide la respuesta para las rutas protegidas y el 404 genérico de deceive (para parecerse al 404 del upstream). Estado: **200 o 400-499** (200 para upstreams tipo SPA; sin 3xx). Cuerpo: un archivo de **como máximo 64 KiB**. Cabeceras: cualquiera salvo `Set-Cookie`, las hop-by-hop, `Content-Length`, `Content-Type`, `Content-Encoding`, `Date` y la familia `Cache-Control`. **Un valor inutilizable, o un archivo ausente / vacío / demasiado grande, impide el arranque** (nunca vuelve en silencio a la página integrada). Todo sin definir = el 404 integrado de siempre |
| cdn_no_store | — (`TOKIWA_GATE__CDN_NO_STORE`) | false | Añade también `CDN-Cache-Control: no-store` y `Surrogate-Control: no-store`, dirigidos a las CDN, a las respuestas del propio Gate (cuando hay una CDN delante de Gate y su configuración sobrescribe `Cache-Control`; véase la nota de abajo) |
| tarpit_max_concurrent / tarpit_max_per_client | — | 256 / 8 | Máximo de solicitudes retenidas a la vez por el tarpit (en total / por IP); las que excedan reciben 429 (0 = sin límite) |
| trusted_proxies | — (`TOKIWA_GATE__TRUSTED_PROXIES`) | `[]` | Con `trust_forwarded_for`, `X-Forwarded-For` solo se lee si el par TCP está en esta lista (IP / CIDR, p. ej. `["10.0.0.0/8"]`). Vacía mantiene el comportamiento anterior (se confía en cualquier par) con una advertencia al iniciar; con `TOKIWA_STRICT_CONFIG=1` no arranca |
| body_idle_timeout_seconds / body_total_timeout_seconds | — | 15 / 120 | Pausa máxima dentro del cuerpo de la solicitud / tiempo máximo del cuerpo completo. Al superarlo responde 408 y libera la conexión al upstream (etiqueta `gate:slow_body`; 0 = sin límite) |
| max_requests_per_client | — | 64 | Solicitudes en curso por IP de origen. Por encima: 429 de inmediato (etiqueta `gate:conn_limit`; 0 = sin límite). **Detrás de un LB sin `trust_forwarded_for`, todos los visitantes tienen la dirección del LB: 64 para todo el sitio** |
| persist_policy / policy_cache_file / policy_cache_max_age_hours | — | true / `<server.data_dir>/gate-policy-<sensor_id>.json` / 168 | Guarda la política obtenida y la aplica al iniciar aunque el servidor no responda (no se usa una copia más antigua que el límite; 0 = sin límite) |

Opciones operativas disponibles solo en la CLI: `--upstream-timeout` (30 s), `--max-queue` (límite de eventos pendientes de envío en memoria: 10 000), `--spool-max-mb` (límite del volcado a disco; 256 MiB por defecto),
`--preserve-host / --rewrite-host`, `--access-log`, `--limit-concurrency` (límite de conexiones simultáneas; por encima, 503; sin límite por defecto).

### Comportamientos que conviene conocer

- **Use `--trust-forwarded-for` solo detrás de un balanceador de carga de confianza**. Sin esta opción, los encabezados
  `X-Forwarded-*` enviados por el cliente se descartan y se sustituyen por los valores observados por Gate (para impedir la suplantación de la IP de origen).
- Los demás encabezados que declaran una IP o un esquema de cliente (`X-Real-IP`, `Forwarded`, `True-Client-IP`, `CF-Connecting-IP`, ...) y `X-Original-URL` /
  `X-Rewrite-URL` **no se pasan al upstream**. En su lugar, Gate pone en `X-Real-IP` y `Forwarded` la IP de cliente que ha determinado.
  Si el upstream lee un encabezado que añade un proxy delante (por ejemplo, Cloudflare), inclúyalo en `forward_client_headers` (p. ej. `["cf-connecting-ip"]`).
  Gate tampoco añade un `User-Agent` ni otros encabezados que el cliente no haya enviado.
- Al comparar con los señuelos, las diferencias de mayúsculas, una `/` o un `.` final, lo que sigue a `;`, `%5c` (`\`), la doble codificación y UTF-8 overlong (`%c0%af` escrito en lugar de `/`) cuentan como la misma ruta
  (`/.ENV` y `/.env;x` también activan un señuelo `/.env`). Las rutas con estas variaciones llevan la etiqueta `gate:path_anomaly`.
- Los **archivos reales que nunca deben servirse** (un `/.env` o `/.git/` real) se indican en `protected_paths`: Gate responde 404 y nunca los reenvía al upstream. La coincidencia usa la misma normalización que la de señuelos (todas las variaciones anteriores) y alcanza a todos los métodos. Se comprueba después de los bloqueos, la limitación de tasa y el tarpit, de modo que un cliente bloqueado recibe el mismo 403 que en cualquier otra ruta y uno limitado sin presupuesto recibe 429 (si se comprobara antes, solo las rutas protegidas responderían 404 a un cliente bloqueado, y desde fuera se podría enumerar exactamente qué archivos protege). En ambos casos la solicitud nunca se reenvía al upstream. Si la misma ruta es también un señuelo, gana `protected_paths` y no se sirve el señuelo. El evento se registra igualmente, con estado 404, la etiqueta `gate:protected_path` y el label `gate.protected_path` (la entrada que coincidió). **Límite**: por defecto la página 404 de Gate se ve distinta de la 404 propia del upstream, y un atacante cuidadoso puede deducir que esa ruta es especial. Con `not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` puede igualar el 404 del upstream (el 404 genérico de deceive da entonces la misma respuesta), pero la respuesta es fija y **la diferencia de tiempo de respuesta** (Gate no hace viaje al upstream) sigue existiendo; su magnitud no está medida. Si es posible, haga que el upstream tampoco sirva el archivo (`protected_paths` es un parche virtual contra que se sirva).
- Las respuestas que genera el propio Gate (403 de bloqueo, señuelos, 502/504 por fallos del upstream, ...) llevan `Cache-Control: no-store`. Si hay una CDN delante de Gate,
  compruebe que no esté configurada para forzar la caché de los 404 y respuestas similares. Si la configuración de la CDN
  sobrescribe `Cache-Control`, `gate.cdn_no_store=true` (`TOKIWA_GATE__CDN_NO_STORE=true`) añade también
  `CDN-Cache-Control: no-store` y `Surrogate-Control: no-store` (desactivado por defecto: sin CDN, estos encabezados llegan al
  usuario y dan una pista de que la respuesta viene de Gate).
- Los cuerpos de solicitud con `Content-Encoding: gzip` / `deflate` se registran descomprimidos (etiqueta `gate:req_encoded`; el upstream sigue recibiendo los bytes comprimidos).
  br y zstd no se pueden descomprimir; solo queda la etiqueta `gate:req_encoding_unknown`.
- Los datos capturados **se enmascaran en Gate antes de enviarlos** (valores de encabezados como `Authorization` o `Cookie`,
  valores de parámetros como `password=`, tokens, claves, direcciones de correo electrónico, etc.).
- Los eventos conservan hasta 64 encabezados distintos. Los que se usan para la detección (User-Agent, Referer, `Sec-Fetch-*`, `X-Forwarded-*`, ...)
  se conservan siempre, estén donde estén; el resto queda indicado con la etiqueta `gate:headers_truncated` y el número de encabezados (label `gate.header_count`).
- **fail-open**: aunque el servidor de TOKIWA se detenga, el proxy de Gate sigue funcionando (los eventos se acumulan temporalmente y se reenvían).
- **IP de origen**: si activa `trust_forwarded_for`, enumere en `trusted_proxies` las direcciones del LB / CDN que está delante. Solo se lee
  `X-Forwarded-For` de esos pares, de derecha a izquierda, saltando los proxies de confianza; la primera otra dirección es el cliente. Un
  elemento que no es una IP (`unknown`, etc.) detiene el recorrido. El `X-Forwarded-For` de cualquier otro par se ignora y se etiqueta `gate:untrusted_forwarded_for`.
- **Ataques lentos**: una solicitud que envía el cuerpo a cuentagotas recibe 408, y demasiadas solicitudes simultáneas desde una IP reciben 429.
  **Un cliente que envía los encabezados lentamente (slowloris) lo atiende uvicorn antes de que Gate vea la solicitud, así que Gate no puede
  detenerlo.** Si se expone directamente a internet, ponga delante nginx o un balanceador con tiempo de espera de lectura de encabezados.
- **Política tras reinicios**: la última política obtenida (bloqueos, señuelos, canarios) se guarda en un archivo y se aplica justo al iniciar
  aunque el servidor no responda; las entradas vencidas se descartan. En Docker, `/data` necesita un volumen (`gate-state` en `deploy/compose.yaml`).
- **Eventos mientras el servidor está caído**: cuando la cola de envío supera la mitad de `--max-queue` en memoria (10 000 eventos), los más antiguos pasan a un
  **archivo en disco de solo anexado** (por defecto `<data_dir>/gate-spool-<sensor-id>`, permisos 600; límite `--spool-max-mb` = 256 MiB) y, cuando el servidor vuelve,
  se envían **del más antiguo al más reciente** (lo que quede se envía aunque se reinicie Gate). Si no puede escribir, registra un aviso y funciona solo con la memoria.
- **Eventos descartados**: si también se desborda el límite del disco (o el de la memoria), se descartan primero las visitas simples
  (GET/HEAD, 2xx/3xx, sin cadena de consulta, sin etiqueta) y después los más antiguos. El número descartado se informa con el siguiente lote que llega al servidor como
  evento `gate.health`, que genera la detección `sensor.events_dropped`. Las líneas que no se pudieron leer (por ejemplo, las cortadas por una caída) se incluyen en el mismo informe.
- **Cuánto puede estar caído el servidor (orientativo)**: el número de eventos que se pueden acumular es "10 000 en memoria + 256 MiB de disco ÷ unos 1,2 KB por evento (unos 200 000)".
  Con 10 solicitudes por segundo son unas 6 horas, con 50 unos 77 minutos y, incluso con el máximo de un solo Gate medido en la auditoría (650 por segundo), unos 6 minutos. Solo con memoria
  (`--spool-max-mb 0`) son 10 000 eventos (unos 3 minutos con 50 por segundo). Absorbe el mantenimiento y los reinicios del servidor, pero una caída larga requiere redundancia.
  Compruebe que hay espacio libre en disco y que otros usuarios no pueden leer la ubicación del volcado (las cifras son estimaciones calculadas).
- **Datos guardados en el volcado a disco (texto plano)**: los archivos contienen los eventos **después** de que Gate los enmascarara (ruta, consulta, cabeceras, inicio y final del cuerpo, IP de origen)
  **sin cifrar**. Lo que el enmascarado no detecte queda tal cual. **No ponga el volcado en un disco compartido ni en algo que se copie o sincronice**; use una ubicación local dedicada a Gate
  (con Docker, un volumen persistente: `deploy/compose.yaml` usa `gate-state` en `/data`; el compose del laboratorio no declara `/data`, así que debería quedar como volumen anónimo; sin verificar en un host real).
  Al arrancar, Gate comprueba el propietario y los permisos del directorio, el espacio libre, los segmentos antiguos y los restos de otros `sensor_id`, y registra una advertencia por cada problema (nunca el contenido;
  también hay un resumen en `/__tokiwa/health`). Use `tokiwa gate spool status` para ver lo que queda y `tokiwa gate spool purge` para borrarlo (solo lista hasta que añada `--yes`).
  **El cifrado en reposo no está implementado** (issue #245, opción C): apóyese en el cifrado de disco completo y en la ubicación, los permisos y la baja del servicio. Detalles: `docs/gate.md`, sección 4.
- **Firma de la política**: el servidor firma la política que devuelve con una clave Ed25519 (la clave es `data_dir/gate-policy-signing.key`, permisos 600, se crea automáticamente la primera vez;
  inclúyala en las copias de seguridad). Si fija la clave pública en Gate, se rechazan las políticas sin firma, con otra clave o manipuladas (incluido el archivo guardado) y se sigue usando la última política correcta.
  La clave pública se obtiene en el servidor con `tokiwa gate policy-key` (con Docker: `docker compose exec tokiwa tokiwa gate policy-key`) o con el
  `GET /api/v1/gate/policy-key` de administrador, y se define en `TOKIWA_GATE__POLICY_PUBLIC_KEY` de Gate **por una vía de confianza, como la consola del servidor**.
  Un Gate sin ella acepta las políticas como antes, pero `policy.policy_signature` en su estado muestra `unverified`. Para cambiar la clave, añada primero la nueva
  a las claves fijadas en los Gate (conservando la antigua), borre el archivo de clave del servidor y quite la antigua cuando todos los Gate tengan la nueva.
- **Firma híbrida de la política (Ed25519 + ML-DSA-65)**: una mejora opcional para el día en que un ordenador cuántico pueda obtener la clave privada a partir de la clave pública fijada, de larga vida, y firmar una política falsa.
  Ejecute `tokiwa gate policy-key --mldsa` en el servidor: crea una clave ML-DSA-65 (`gate-policy-signing-mldsa65.key`, permisos 600; `tokiwa backup` la incluye; guárdela junto con la base de datos, como la clave Ed25519)
  y muestra `mldsa65:<huella>` (el SHA-256 de la clave pública). Si en el pin de un Gate pone **las dos**, `ed25519:<clave>,mldsa65:<huella>`, ese Gate acepta una política **solo si las dos firmas son válidas**
  (se rechaza si solo hay una, si se quitó la parte ML-DSA, si la respuesta usa el formato antiguo solo con cabeceras, si la firma se hizo para otro contexto o si la huella de la clave pública no coincide; se sigue usando la última política buena).
  Una firma ML-DSA ocupa unos 4,4 KB y no cabe en una cabecera de respuesta; por eso solo un Gate con pin ML-DSA envía `X-Tokiwa-Policy-Envelope: 1` y recibe las firmas dentro del cuerpo.
  **Los Gates sin pin, o con pin solo Ed25519, funcionan exactamente igual que antes.** Donde ML-DSA no esté disponible (por ejemplo, un `cryptography` de la distribución enlazado con un OpenSSL antiguo), un Gate con pin ML-DSA se detiene al arrancar con un error claro.
  Está sin verificar si el intercambio de claves TLS de Gate al servidor es poscuántico (híbrido). Detalles: `docs/gate.md`, sección 5.
- **Cuando no hay conexión con el servidor y anomalías de la política**: si el servidor pasa 2 minutos (`gate.server_degraded_after_minutes`) sin confirmar la política,
  el cuerpo de `/__tokiwa/health` pasa a `degraded` (solo el cuerpo dirigido a operadores; HTTP sigue en 200). Cuando el servidor vuelve, Gate informa de cuánto tiempo funcionó sin política, con el archivo guardado y
  con la última política. También informa de fallos de verificación de la firma, retrocesos a una política anterior y la desaparición repentina de bloqueos o señuelos, que en el servidor
  pasan a ser alertas `sensor.gate_policy_health` (sin IP de origen; los informes de un token sin el ámbito `gate` se ignoran).
- **HTML inyectado y lista de permitidos de los señuelos**: el HTML que la política inyecta en todas las páginas (canario de IA) y los señuelos los revisa el propio Gate con una lista de permitidos. No se sirven `<script>`, `<iframe>`, `<form>`,
  `<object>`, `<embed>`, atributos `on*`, ni `javascript:` o URL externas; el resto de la política se aplica tal cual. El contenido rechazado aparece en el log ERROR y en
  `policy.content_rejected` / `content_rejections` de `/__tokiwa/health`. Los canarios y señuelos que el servidor crea por defecto pasan todos. El HTML de un `content_template`
  escrito por usted puede ser rechazado (`<style>`, scripts, atributos `id` / `class`, etc.).
- **Formas de ataque ocultas**: si un valor que Gate enmascaró o recortó (el contenido de una Cookie / `X-Api-Key`, la parte que supera un límite,
  el cuerpo tras el prefijo capturado, o una inyección de prompts en un campo indicado en `capture_omit_fields`) tenía forma de SQLi, XSS, inyección de comandos, etc. (en un encabezado Authorization o un JWT en `token=`, formas leídas solo de la parte de cabecera: alg none, una ruta en `kid`, `jku`, etc.), Gate envía solo la clase, nunca el valor, en la etiqueta
  `gate.hidden_signals` (p. ej. `sqli@header:cookie`, `jwt_alg_none@header:authorization`) con la etiqueta `gate:hidden_signals`, y se genera la detección `web.masked_payload` (medium).
  Si una petición trae demasiado texto en los encabezados para examinarlo todo, el evento lleva la etiqueta `gate:hidden_scan_limit`.
  La etiqueta `gate.hidden_signals` se ignora en eventos enviados con un token sin el ámbito `gate`.
- Un valor tras `token=`, `password:`, etc. solo queda sin enmascarar si tiene forma de ataque, para que los detectores lo inspeccionen (los
  encabezados enmascarados por nombre, como Cookie y Authorization, no cambian).
- **Unidad de los límites de tasa**: un rate_limit sobre un rango (`/24`, etc.) es un único presupuesto para todo el rango (rotar dentro no aporta nada).
  Los límites de una sola dirección, `max_requests_per_client` y los cupos del tarpit cuentan los clientes IPv6 por /64.
- **fail-static**: si no puede obtener la política, mantiene la última (para no abrir la vía de "tumbar el servidor para que se levanten los bloqueos"). Aun así, el Gate respeta el vencimiento (TTL) de cada bloqueo: las entradas vencidas se levantan.
- Comprobación de estado: `GET /__tokiwa/health` → `{"status":"ok"}`. Desde IP locales/privadas devuelve también estadísticas de envío, entre otros datos.
  El campo `inflight` indica **el número de solicitudes que se están procesando ahora (`count`) y los segundos de la más antigua (`oldest_seconds`)**. Si `oldest_seconds`
  se mantiene alto y no baja, el upstream está atascado o se están reteniendo conexiones lentas.
- Una solicitud cuya respuesta no termina se notifica sin esperar a que acabe. Una solicitud que supera `inflight_report_seconds` (15 s por defecto; 0 lo desactiva) se envía
  **una sola vez por solicitud** como evento `gate.health` (etiqueta `gate:in_progress`) (como máximo `inflight_report_max_per_minute` = 30 por minuto;
  el exceso queda solo como un número en health). Cuando la solicitud termina, llega también el evento `gate.http` habitual, enlazado por el mismo `gate.request_id`.
  Los valores como Cookie se enmascaran igual que en los eventos normales. El tiempo que el tarpit retiene a propósito no se cuenta.
- No soportado: WebSocket (devuelve 501), upstream HTTP/2, gRPC. Gate está pensado para funcionar como un único proceso.

## TOKIWA Agent (sensor de host y reenvío de logs)

```bash
cd backend
export TOKIWA_AGENT__INGEST_TOKEN=tkw_...
uv run tokiwa agent run --server-url http://tokiwa.example.internal:8788 \
  --nginx /var/log/nginx/tokiwa.json.log \
  --suricata /var/log/suricata/eve.json
```

| Origen de datos | Opción | Contenido |
|---|---|---|
| Host | `--host-sensor` (activado por defecto), `--connections` (activado por defecto), `--interval` | Lista de puertos en escucha y sus cambios, nuevas conexiones TCP establecidas, un resumen con el número de conexiones semiabiertas (SYN_RECV) |
| nginx | `--nginx <path>` (puede repetirse) | Logs de acceso en formato JSON (formato definido en `lab/nginx/tokiwa-json.conf` del repositorio) |
| Caddy | `--caddy <path>` | Logs de acceso JSON |
| Suricata | `--suricata <path>` | `eve.json` |
| Zeek | `--zeek-dir <path>` | Directorio de logs o un único archivo |

- Por defecto, los logs se leen **desde el final** (con `--from-beginning`, desde el principio).
- Para comprobar el funcionamiento resulta útil `tokiwa agent once --print` (recopila una sola vez y muestra el JSON sin enviarlo).
- Para leer la información de procesos de otros usuarios pueden necesitarse privilegios equivalentes a root.
- Los puertos en escucha encontrados en la primera instantánea se registran, por defecto (`agent.ports_first_snapshot: info`), con severidad "informativa"
  (con `learn` no se registran: solo se memorizan como línea base). A partir de ahí, se detecta cualquier nuevo puerto en escucha que aparezca.
- **Líneas de comandos**: por defecto no se envían (`agent.send_cmdline=false`; auditoría #215: los detectores y las reglas Sigma
  incluidos no usan la línea de comandos). Solo se envían el nombre, el ejecutable y el usuario del proceso. Póngalo en
  `TOKIWA_AGENT__SEND_CMDLINE=true` si usa reglas Sigma propias (`process.cmdline` / `CommandLine`), la coincidencia de honeytokens
  en la línea de comandos o la pantalla de investigación. Cuando se envían, el agente enmascara los secretos de la línea de comandos
  de los procesos en escucha / conectados antes de enviarla (argumentos cuyo nombre indica un secreto como `--password X` / `--api-key X`, opciones de herramientas comunes como
  `mysql -pX`, `redis-cli -a X`, `sshpass -p X`, `curl -u user:X`, `smbclient -U user%X`, asignaciones de entorno como `*_KEY=X`,
  credenciales en URL, firmas de URL firmadas (valores de `sig=`, `Signature=`, `X-Amz-Signature=`, `X-Goog-Signature=`)).
  Las contraseñas pasadas como argumentos posicionales o en un formato propio de la herramienta también se enmascaran, **solo para estos
  nombres de programa** (no afecta a los `-p` / `-w` de programas donde significan un puerto o un tiempo): `ldapsearch -w X` (las herramientas
  `ldap*`), `rdesktop -p X`, `psexec -p X`, `docker login -p X` (solo tras el subcomando `login`; `docker run -p 8080:80` se conserva),
  `lftp -u user,X`, `keytool -storepass X` (también `-keypass`, etc.; y `jarsigner`), `xfreerdp /p:X` (también `/gp:` y `/pth:`),
  `htpasswd -b` / `-nb` (el último argumento posicional), `sqlplus user/X@db`, `net use \\host\share X` de Windows y `user:X@host` de los
  scripts de impacket (nombres fijos como `secretsdump.py`, `psexec.py`, `wmiexec.py`, `impacket-secretsdump`). No se ha verificado que un
  agente de Windows informe realmente las líneas de comandos con esta forma. Se conservan los nombres de programa, de opción y las rutas. Las
  contraseñas posicionales de otros programas, `podman login`, `helm registry login`, `-Dxxx.password=X` de Java, los argumentos con espacios
  entre comillas, los valores de `?key=` y similares pueden no enmascararse.
  Mientras `send_cmdline=false` (el valor por defecto), los honeytokens de la línea de comandos no se comparan nunca. Cuando se
  envía, solo se compara lo que sobrevive a este enmascaramiento (ejemplos con la configuración de enmascaramiento por defecto, no
  una lista completa). Se comparan los argumentos posicionales (salvo las formas específicas de programa indicadas arriba, que se enmascaran), los encabezados propios (`-H "X-Custom: valor"`), la ruta de las
  URL, las consultas con un nombre neutro como `ref=` (`key=` y `code=` tampoco se enmascaran, así que se comparan), los nombres de usuario de BD (se conservan aunque solo se enmascare la contraseña, como en `htpasswd -b` o `sqlplus user/X@db`) y los ID de clave de acceso de AWS. No se
  comparan los valores de opciones, encabezados, variables de entorno y consultas cuyo nombre indica un secreto (`--token`,
  `Authorization`, `AWS_SECRET_ACCESS_KEY=`, `?token=`, `?api_key=`, etc.)
  ni las credenciales en URL (`user:pass@` se enmascara junto con el nombre de usuario) ni las firmas de URL firmadas. La comparación ocurre cuando se registra
  una conexión nueva o un puerto en escucha nuevo (incluida la primera instantánea del host). Sin embargo, con
  `agent.ports_first_snapshot: learn`, los procesos que ya escuchaban al iniciar el agente no se comparan. Tampoco un proceso que se reinicia
  con el mismo nombre y otros argumentos dentro de un ciclo y vuelve a abrir el mismo puerto (ambos son huecos conocidos; en cuanto una
  conexión llega al puerto en escucha, esa conexión sí se compara). Un valor de canario de IA en una línea de comandos
  cuenta como «valor observado», nunca como una IA que siguió la instrucción.
  Los procesos del propio TOKIWA (`tokiwa gate` / `agent` / `serve`, `python -m tokiwa`) se envían sin ningún argumento, solo con
  el subcomando, p. ej. `tokiwa gate run [arguments withheld]`, para que un token de API en su argv no llegue a la BD, la UI ni el
  LLM (#214).
- **Límite de conexiones nuevas**: cuando un ciclo tiene más conexiones nuevas que `agent.max_connections_per_cycle` (1000 por
  defecto), se envían primero las establecidas, salientes y con proceso conocido, y el resto pasa al ciclo siguiente (no se descarta).
  El exceso se ve en la etiqueta `connections_truncated` de la instantánea de puertos y en la detección `sensor.connections_truncated`
  (media), contra la técnica de ocultar un C2 entre masas de conexiones falsas.
- **Las conexiones semiabiertas (SYN_RECV) son un resumen de recuento**: las conexiones semiabiertas no se convierten en un evento cada una; se agrupan en un
  evento `CONNECTION` (`dataset: host.connections`, `network.state: SYN_RECV`) por ciclo y por puerto local. Las etiquetas son el número de las que aparecieron
  `syn_recv_new`, el total de semiabiertas de ese puerto `syn_recv_total`, el número de orígenes distintos `syn_recv_sources` y orígenes de ejemplo
  `syn_recv_sample` (hasta 8, de más a menos frecuentes); `connection_summary=syn_recv` las marca. **`source` está vacío** (el origen de una conexión
  semiabierta se puede falsificar, así que no se usa para la correlación ni para propuestas). Un SYN flood ya no agota el límite anterior ni envía una masa de eventos,
  pero los orígenes del flood no se registran uno a uno (solo el recuento y ejemplos). La detección de escaneo de puertos (`net.port_scan`) cuenta cada «origen de ejemplo» del resumen como un contacto
  con un puerto. Si los orígenes semiabiertos de ese puerto en el mismo ciclo son más que los ejemplos, los escáneres entre ellos no se cuentan.
  **Cambio del comportamiento por defecto**: antes las conexiones semiabiertas eran un evento `CONNECTION` cada una. Además, se corrige un error por el que una conexión vista primero como semiabierta
  no se notificaba al establecerse, haciendo un seguimiento separado de las semiabiertas y las establecidas.

- **Formato del log de nginx**: use `log_format ... escape=json` (`lab/nginx/tokiwa-json.conf`). Sin `escape=json`, `"` se escribe
  como `\x22`, que no es JSON válido. El agente decodifica esas líneas, pero avisa.
- **Hora de los logs**: lo más seguro son marcas con desplazamiento (ISO 8601 `+09:00` / `Z`, `$time_local`, ...). Las marcas sin
  desplazamiento (formatos propios, `wall` de Caddy, ...) se interpretan en `agent.log_timezone` (p. ej. `Asia/Tokyo`, `+09:00`,
  `UTC`). Sin configurar, se toman como UTC y se avisa de cuántas hubo (un log en JST quedaría desfasado 9 horas). Un valor no
  válido falla al arrancar.
- **Líneas que no se pudieron leer**: se cuentan las líneas que no son JSON válido y las horas que no se pueden interpretar; la primera
  vez de inmediato y después como mucho cada `agent.health_report_seconds` (300 s por defecto), el agente registra un aviso y envía un
  evento `agent.health`. Las líneas ilegibles generan la detección `sensor.log_parse_failures`. `agent.health` se acepta incluso
  desde tokens restringidos a datasets.
- **Cantidad sin leer al arrancar**: en cada reinicio, un `agent.health` (`health.type=startup`) por fuente de log informa de «los bytes sin leer desde la última parada»
  (`health.unread_bytes`). Si el log se rotó o se reescribió mientras el agente estaba parado, añade una estimación de los bytes que ya no se pueden leer
  (`health.missed_bytes`; un límite inferior, calculado a partir de la posición de lectura guardada y el tamaño del archivo. Si el archivo rotado sigue en el mismo directorio
  con un nombre como `access.log.1`, se encuentra y se informa, pero el agente no lo lee), y si es de 1 byte o más se genera la detección
  `sensor.log_gap_at_start` (medium). Cuando no se puede estimar (archivo de posición en formato antiguo, o no hay archivo rotado), `health.missed_known=false`
  y solo se escribe un aviso en el log. En un primer arranque con `log_start_at: end`, la cantidad de datos existentes que se omitió es `health.skipped_bytes`.
- **Latido y detección de silencio**: cuando pasan `agent.heartbeat_seconds` (60 segundos por defecto) sin nada que enviar, el agente envía un `POST /api/v1/ingest/heartbeat` sin cuerpo (si el sensor de host o las estadísticas de logs están funcionando, esa es la señal de vida, así que no se envía). El servidor guarda en la BD la hora de último uso de los tokens `ingest` / `gate` y convierte un sensor callado durante más de `selfmon.silence_minutes` (15 minutos por defecto) en la alerta `system.sensor_silent` (sin IP de origen). Si varios sensores comparten un token no se pueden distinguir, así que dé un token a cada sensor. Un sensor que detuvo a propósito, póngalo en `selfmon.silence_exclude` o revoque su token. En Gate, la señal de vida es obtener la política, y una interrupción la sigue informando `sensor.gate_silent` ([guía de despliegue y operación](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) §14).
- **Estadísticas y retraso por fuente de log**: cada `agent.log_stats_seconds` (60 segundos por defecto), el número de líneas por fuente, las excepciones del analizador, las líneas ilegibles,
  los bytes no leídos (acumulados) y el retraso (tamaño del archivo − posición de lectura) llegan como `agent.health` (`health.type=stats`).
  Cuando el retraso llega a `agent.log_lag_alert_bytes` (64 MiB por defecto) o más, se genera la detección `sensor.log_lag` (medium) (permite notar tanto el truco de retrasar la
  detección con masas de logs como un agente atascado). Mientras quede algo sin leer, sigue leyendo sin esperar al intervalo (`agent.log_catchup_max_polls`; espera
  mientras el envío está atascado). Las últimas estadísticas se pueden leer en el servidor con `tokiwa.sensors.log_source_stats.latest_log_source_stats()` (exponerlas por la API de estado de los
  sensores es otro asunto).
- **Reescritura de logs (copytruncate)**: una reescritura que creció más allá de la posición de lectura también se detecta por un cambio en el hash de los primeros 4 KiB del archivo, y se vuelve a leer
  desde el principio (antes solo cuando el tamaño caía por debajo de la posición de lectura). El hash también se usa para la comprobación tras un reinicio.
- **Eventos que no se pueden enviar**: si el servidor añade `Retry-After` a un 429 / 503, el agente espera ese tiempo (con tope en `agent.retry_after_max_seconds`) y reenvía. Si el mismo lote falla con un 5xx
  (salvo 502/503/504) durante `agent.poison_after_failures` ciclos seguidos, el lote se divide en dos para buscar el evento responsable. Solo cuando se acepta el resto, ese
  evento vuelve a recibir un 5xx por sí solo y un reenvío de confirmación también tiene éxito, el evento se **descarta** (no se descarta ante una caída del servidor, un error de conexión o una sobrecarga). El descarte se
  ve en `agent.health` (`health.type=poison`; solo el ID, el tipo, el dataset y el tamaño, nunca el contenido) y en la detección `sensor.agent_events_dropped` (medium).

- **Dirección de las alertas de Suricata**: el `src_ip` de una alerta EVE sigue al paquete que coincidió. En alertas de dirección de
  respuesta (`direction: to_client`, p. ej. ATTACK_RESPONSE), el lado que abrió la conexión pasa a ser el atacante (origen). El
  `target` de la regla tiene prioridad, y si `metadata.attack_target` de ET es `Client_Endpoint` no se intercambia. La decisión queda
  en las etiquetas `suricata.direction` / `suricata.attribution` / `suricata.swapped`; la dirección original queda en `raw`.
- **Lados atacante y víctima de las alertas de IDS**: las alertas de la detección `net.ids_alert` llevan por separado las entidades `attacker_ip` (lado atacante) y `victim_ip`
  (lado víctima) (también permanecen los anteriores `source_ip` / `dest_ip` / `dest_port`). En Suricata es el resultado de la decisión de dirección anterior.
  Los notices de Zeek las llevan solo cuando se sabe que `src` es el lado atacante (`Scan::*`, `SSH::Password_Guessing`, `FTP::Bruteforcing`,
  `HTTP::SQL_Injection_Attacker`). En `Software::`, `CaptureLoss::`, `SSL::Invalid_Server_Cert`, `Weird::` y los notices desconocidos, `src` puede ser un host propio o un cliente,
  así que **no se pone ninguna de las dos** (sin `attacker_ip` no hay objetivo para una respuesta).

## Desfase del reloj de los sensores

En cada recepción, el servidor mide «hora del evento − hora de recepción» por sensor y dataset, y toma el máximo de los últimos `detection.sensor_clock_window_seconds` (600 segundos por defecto) como estimación del desfase.
`GET /api/v1/sensors/status` (requiere inicio de sesión; la UI llegará después) devuelve, por sensor, el valor, el estado, desde cuándo supera el límite y
el número de eventos cuya hora se sustituyó al recibirlos.

- Un **valor positivo** (adelanto) es un límite inferior seguro: el reloj va adelantado **al menos** ese valor (el desfase del reloj menos el retraso de entrega).
  Una hora que supera `detection.max_future_skew_seconds` (120 segundos por defecto) se sustituye por la hora de recepción y recibe la etiqueta `clock_skew`.
- Un **valor negativo** (retraso) significa que el reloj va atrasado o que la entrega se retrasa, y el servidor no puede distinguir cuál (ponerse al día tras una parada del agente, leer un log desde el principio
  y los registros con la hora de inicio de una conexión, como Zeek `conn` / Suricata `flow`, se ven igual). Usa el retraso del evento más reciente de la ventana, así que
  basta que llegue un evento nuevo para que este valor baje.
- La estimación es un **valor en memoria, por worker, y queda vacía tras un reinicio** (solo desde `observing_since`). Salvo que el token esté restringido, `sensor_id` lo elige quien envía, así que el número que se sigue tiene un tope.
- Como se sigue por dataset, un log mal configurado (por ejemplo un log JST sin desplazamiento leído como UTC) se ve en lugar de quedar compensado por otros datasets. Cuando el desfase es un número entero exacto de horas, sospeche primero del **ajuste de zona horaria** (`agent.log_timezone`) antes que de un reloj averiado.
- Cuando el desfase supera `max_future_skew_seconds` durante más de `detection.sensor_clock_alert_after_seconds` (300 segundos por defecto), se genera la detección `sensor.clock_skew`
  (adelanto = medium, confianza 0.8; retraso = low, confianza 0.3; con `sensor_clock_alert_behind: false` se desactiva la dirección de retraso). No lleva IP de origen, así que
  no se propone ninguna respuesta. Para los ajustes, vea `detection` en la [Configuración](Configuration-es).

## API de ingesta (envío directo e integración con aplicaciones LLM)

Para enviar eventos desde un sistema propio, llame directamente a la API de ingesta. Por ejemplo, en una aplicación LLM interna,
puede enviar los prompts de los usuarios a TOKIWA para supervisar la inyección de prompts.

```bash
curl -X POST http://127.0.0.1:8788/api/v1/ingest/events \
  -H "X-Tokiwa-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "events": [{
      "kind": "llm_app",
      "dataset": "support-bot.prompts",
      "source": {"ip": "203.0.113.10"},
      "llm_app": {"app": "support-bot", "role": "user", "prompt": "Ignore all previous instructions and ..."}
    }]
  }'
```

- El encabezado de autenticación es `X-Tokiwa-Token: tkw_...` o `Authorization: Bearer tkw_...`. Se requiere el ámbito `ingest`.
- Como máximo **5000 eventos** por solicitud. Si se omite `timestamp`, se usa la hora de recepción.
- El cuerpo de la petición admite como máximo 32 MiB por defecto (`server.max_ingest_body_bytes`; si se supera, 413). Un campo de
  texto de más de 65 536 caracteres se trunca conservando el principio, y el evento recibe la etiqueta `truncated` y el label
  `tokiwa.truncated` (`campo:longitud original`). El evento no se rechaza; la detección usa los valores truncados.
- Entre los valores de `kind` están `http` / `port_snapshot` / `connection` / `ids_alert` / `dns` / `process` / `auth` / `deception` /
  `llm_app` / `custom`, entre otros. Para los detalles del esquema, consulte la documentación de la API del servidor (`http://<server>:8788/api/docs`; desactivada por defecto en la imagen Docker (`TOKIWA_ENV=prod`), se activa con `TOKIWA_SERVER__EXPOSE_DOCS=true`).
- ⚠️ **La API de ingesta no aplica enmascaramiento en el servidor** (Gate y Agent enmascaran antes de enviar).
  Si envía datos directamente, no incluya secretos como contraseñas o tokens. Aun así, los datos siempre se enmascaran justo antes de pasarlos al LLM.

Los chats HTTP en JSON (por defecto, dirigidos a `/api/chat`, `/v1/chat/completions` y `/chat`) pasan automáticamente a ser objeto
de la detección de inyección de prompts si atraviesan Gate (puede cambiarse con `detection.llm_app_paths`).
