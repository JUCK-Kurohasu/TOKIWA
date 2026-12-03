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
| ingest_token | `--token-file` (evite `--token`: se ve en `ps`) | Ninguno | Requiere los ámbitos `ingest` y `gate`. También sirve la variable de entorno `TOKIWA_GATE__INGEST_TOKEN` |
| capture_body_bytes | `--capture-body-bytes` | 4096 | Número de bytes iniciales del cuerpo de la solicitud que se capturan (0 = no capturar) |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | Intervalo de obtención de la política |
| trust_forwarded_for | `--trust-forwarded-for` | false | Obtiene la IP de origen de `X-Forwarded-For` (solo de pares en `trusted_proxies`; se lee de derecha a izquierda saltando los proxies de confianza) |
| max_request_headers | — (`TOKIWA_GATE__MAX_REQUEST_HEADERS`) | 100 | Las solicitudes con más líneas de encabezado reciben 431 en lugar de reenviarse (0 = sin límite) |
| forward_client_headers | — (`TOKIWA_GATE__FORWARD_CLIENT_HEADERS`) | `[]` | Encabezados que normalmente se eliminan (ver abajo) y que se pasan sin cambios al upstream |
| tarpit_max_concurrent / tarpit_max_per_client | — | 256 / 8 | Máximo de solicitudes retenidas a la vez por el tarpit (en total / por IP); las que excedan reciben 429 (0 = sin límite) |
| trusted_proxies | — (`TOKIWA_GATE__TRUSTED_PROXIES`) | `[]` | Con `trust_forwarded_for`, `X-Forwarded-For` solo se lee si el par TCP está en esta lista (IP / CIDR, p. ej. `["10.0.0.0/8"]`). Vacía mantiene el comportamiento anterior (se confía en cualquier par) con una advertencia al iniciar; con `TOKIWA_STRICT_CONFIG=1` no arranca |
| body_idle_timeout_seconds / body_total_timeout_seconds | — | 15 / 120 | Pausa máxima dentro del cuerpo de la solicitud / tiempo máximo del cuerpo completo. Al superarlo responde 408 y libera la conexión al upstream (etiqueta `gate:slow_body`; 0 = sin límite) |
| max_requests_per_client | — | 64 | Solicitudes en curso por IP de origen. Por encima: 429 de inmediato (etiqueta `gate:conn_limit`; 0 = sin límite). **Detrás de un LB sin `trust_forwarded_for`, todos los visitantes tienen la dirección del LB: 64 para todo el sitio** |
| persist_policy / policy_cache_file / policy_cache_max_age_hours | — | true / `<server.data_dir>/gate-policy-<sensor_id>.json` / 168 | Guarda la política obtenida y la aplica al iniciar aunque el servidor no responda (no se usa una copia más antigua que el límite; 0 = sin límite) |

Opciones operativas disponibles solo en la CLI: `--upstream-timeout` (30 s), `--max-queue` (límite de eventos pendientes de envío: 10 000),
`--preserve-host / --rewrite-host`, `--access-log`, `--limit-concurrency` (límite de conexiones simultáneas; por encima, 503; sin límite por defecto).

### Comportamientos que conviene conocer

- **Use `--trust-forwarded-for` solo detrás de un balanceador de carga de confianza**. Sin esta opción, los encabezados
  `X-Forwarded-*` enviados por el cliente se descartan y se sustituyen por los valores observados por Gate (para impedir la suplantación de la IP de origen).
- Los demás encabezados que declaran una IP o un esquema de cliente (`X-Real-IP`, `Forwarded`, `True-Client-IP`, `CF-Connecting-IP`, ...) y `X-Original-URL` /
  `X-Rewrite-URL` **no se pasan al upstream**. En su lugar, Gate pone en `X-Real-IP` y `Forwarded` la IP de cliente que ha determinado.
  Si el upstream lee un encabezado que añade un proxy delante (por ejemplo, Cloudflare), inclúyalo en `forward_client_headers` (p. ej. `["cf-connecting-ip"]`).
  Gate tampoco añade un `User-Agent` ni otros encabezados que el cliente no haya enviado.
- Al comparar con los señuelos, las diferencias de mayúsculas, una `/` o un `.` final, lo que sigue a `;`, `%5c` (`\`) y la doble codificación cuentan como la misma ruta
  (`/.ENV` y `/.env;x` también activan un señuelo `/.env`). Las rutas con estas variaciones llevan la etiqueta `gate:path_anomaly`.
- Las respuestas que genera el propio Gate (403 de bloqueo, señuelos, 502/504 por fallos del upstream, ...) llevan `Cache-Control: no-store`. Si hay una CDN delante de Gate,
  compruebe que no esté configurada para forzar la caché de los 404 y respuestas similares.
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
- **Eventos descartados**: cuando la cola de envío se desborda durante una caída del servidor, se descartan primero las visitas simples
  (GET/HEAD, 2xx/3xx, sin cadena de consulta, sin etiqueta). El número descartado se informa con el siguiente lote que llega al servidor como
  evento `gate.health`, que genera la detección `sensor.events_dropped`.
- **Formas de ataque ocultas**: si un valor que Gate enmascaró o recortó (el contenido de una Cookie / `X-Api-Key`, la parte que supera un límite,
  el cuerpo tras el prefijo capturado) tenía forma de SQLi, XSS, inyección de comandos, etc., Gate envía solo la clase, nunca el valor, en la etiqueta
  `gate.hidden_signals` (p. ej. `sqli@header:cookie`) con la etiqueta `gate:hidden_signals`, y se genera la detección `web.masked_payload` (medium).
  La etiqueta se ignora en eventos enviados con un token sin el ámbito `gate`.
- Un valor tras `token=`, `password:`, etc. solo queda sin enmascarar si tiene forma de ataque, para que los detectores lo inspeccionen (los
  encabezados enmascarados por nombre, como Cookie y Authorization, no cambian).
- **Unidad de los límites de tasa**: un rate_limit sobre un rango (`/24`, etc.) es un único presupuesto para todo el rango (rotar dentro no aporta nada).
  Los límites de una sola dirección, `max_requests_per_client` y los cupos del tarpit cuentan los clientes IPv6 por /64.
- **fail-static**: si no puede obtener la política, mantiene la última (para no abrir la vía de "tumbar el servidor para que se levanten los bloqueos"). Aun así, el Gate respeta el vencimiento (TTL) de cada bloqueo: las entradas vencidas se levantan.
- Comprobación de estado: `GET /__tokiwa/health` → `{"status":"ok"}`. Desde IP locales/privadas devuelve también estadísticas de envío, entre otros datos.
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
| Host | `--host-sensor` (activado por defecto), `--connections` (activado por defecto), `--interval` | Lista de puertos en escucha y sus cambios, nuevas conexiones TCP |
| nginx | `--nginx <path>` (puede repetirse) | Logs de acceso en formato JSON (formato definido en `lab/nginx/tokiwa-json.conf` del repositorio) |
| Caddy | `--caddy <path>` | Logs de acceso JSON |
| Suricata | `--suricata <path>` | `eve.json` |
| Zeek | `--zeek-dir <path>` | Directorio de logs o un único archivo |

- Por defecto, los logs se leen **desde el final** (con `--from-beginning`, desde el principio).
- Para comprobar el funcionamiento resulta útil `tokiwa agent once --print` (recopila una sola vez y muestra el JSON sin enviarlo).
- Para leer la información de procesos de otros usuarios pueden necesitarse privilegios equivalentes a root.
- Los puertos en escucha encontrados en la primera instantánea se registran, por defecto (`agent.ports_first_snapshot: info`), con severidad "informativa"
  (con `learn` no se registran: solo se memorizan como línea base). A partir de ahí, se detecta cualquier nuevo puerto en escucha que aparezca.
- **Líneas de comandos**: el agente enmascara los secretos de la línea de comandos de los procesos en escucha / conectados antes
  de enviarla (argumentos cuyo nombre indica un secreto como `--password X` / `--api-key X`, opciones de herramientas comunes como
  `mysql -pX`, `redis-cli -a X`, `sshpass -p X`, `curl -u user:X`, `smbclient -U user%X`, asignaciones de entorno como `*_KEY=X`,
  credenciales en URL). Se conservan los nombres de programa, de opción y las rutas. Las contraseñas pasadas como argumentos
  posicionales y similares pueden no enmascararse, por lo que en hosts que ponen secretos en argv recomendamos
  `TOKIWA_AGENT__SEND_CMDLINE=false` (envía solo nombre, ejecutable y usuario). Los honeytokens pasados como argumentos también se
  enmascaran y no los compara el engaño.
  Los procesos del propio TOKIWA (`tokiwa gate` / `agent` / `serve`, `python -m tokiwa`) se envían sin ningún argumento, solo con
  el subcomando, p. ej. `tokiwa gate run [arguments withheld]`, para que un token de API en su argv no llegue a la BD, la UI ni el
  LLM (#214).
- **Límite de conexiones nuevas**: cuando un ciclo tiene más conexiones nuevas que `agent.max_connections_per_cycle` (1000 por
  defecto), se envían primero las establecidas, salientes y con proceso conocido, y el resto pasa al ciclo siguiente (no se descarta).
  El exceso se ve en la etiqueta `connections_truncated` de la instantánea de puertos y en la detección `sensor.connections_truncated`
  (media), contra la técnica de ocultar un C2 entre masas de conexiones falsas.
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
- **Dirección de las alertas de Suricata**: el `src_ip` de una alerta EVE sigue al paquete que coincidió. En alertas de dirección de
  respuesta (`direction: to_client`, p. ej. ATTACK_RESPONSE), el lado que abrió la conexión pasa a ser el atacante (origen). El
  `target` de la regla tiene prioridad, y si `metadata.attack_target` de ET es `Client_Endpoint` no se intercambia. La decisión queda
  en las etiquetas `suricata.direction` / `suricata.attribution` / `suricata.swapped`; la dirección original queda en `raw`.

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
  `llm_app` / `custom`, entre otros. Para los detalles del esquema, consulte la documentación de la API del servidor (`http://<server>:8788/api/docs`).
- ⚠️ **La API de ingesta no aplica enmascaramiento en el servidor** (Gate y Agent enmascaran antes de enviar).
  Si envía datos directamente, no incluya secretos como contraseñas o tokens. Aun así, los datos siempre se enmascaran justo antes de pasarlos al LLM.

Los chats HTTP en JSON (por defecto, dirigidos a `/api/chat`, `/v1/chat/completions` y `/chat`) pasan automáticamente a ser objeto
de la detección de inyección de prompts si atraviesan Gate (puede cambiarse con `detection.llm_app_paths`).
