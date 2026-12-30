> 🌐 [日本語](Configuration) · [English](Configuration-en) · [中文](Configuration-zh) · **Español**

# Referencia de configuración

## Cómo pasar la configuración y orden de prioridad

Cuanto más arriba en la lista, mayor prioridad.

1. **Variables de entorno** `TOKIWA_*` (los niveles anidados se unen con `__`; por ejemplo: `TOKIWA_LLM__DAILY_BUDGET_USD=10` → `llm.daily_budget_usd`)
2. **Archivo YAML**: la ruta indicada en `TOKIWA_CONFIG` (por defecto, `tokiwa.yaml` en el directorio actual, opcional. Si el archivo indicado en `TOKIWA_CONFIG` no existe o es un directorio, se registra un WARNING al arrancar. `TOKIWA_CONFIG=` (vacío) no lee ningún YAML)
3. **Valores por defecto** (`backend/src/tokiwa/config.py`)

Además, los dos elementos siguientes pueden **sobrescribirse en tiempo de ejecución desde la interfaz web**, y esos valores se guardan en la base de datos.

- Configuración del LLM (**LLM → Settings** (LLM → Configuración)): proveedor, modelos, presupuesto, idioma de salida, clave de API, etc.
- Activación / desactivación de detectores (**Rules → Detectors** (Reglas de detección → Detectores))

**Un valor guardado en la interfaz tiene prioridad sobre las variables de entorno y el YAML para ese campo** (gana el valor de la
base de datos). Se mantiene tras reinicios y restauraciones de la base de datos. Al arrancar, los nombres de los campos del LLM que
difieren de la configuración estática se registran como WARNING (sin los valores). En LLM → Settings, «Sobrescrituras guardadas aquí»
muestra qué campos vienen de la base de datos, y **Restablecer todas las sobrescrituras** (`DELETE /api/v1/llm/config`, solo
administradores, queda en la auditoría) vuelve a la configuración estática. Para fijar la configuración del LLM desde el entorno / YAML
(p. ej. forzar `TOKIWA_LLM__PROVIDER=mock` para que nunca se envíe nada a un LLM externo), establezca
`TOKIWA_LLM__ALLOW_UI_OVERRIDE=false` (`llm.allow_ui_override`, por defecto true). Las sobrescrituras de la base de datos se ignoran y
los cambios desde la interfaz (`PUT /api/v1/llm/config`) devuelven 409. Este ajuste no puede cambiarse desde la interfaz.

Con Docker Compose (`deploy/compose.yaml`), de `.env` solo pasan al contenedor del servidor **las variables que el servidor lee** (no todo `.env`: el servidor no recibe la contraseña del superusuario de PostgreSQL ni el token del Gate). Lo demás que deba recibir, póngalo en `server.env`. `tokiwa config check-env .env` informa de erratas y de variables que el servidor no recibiría ([Instalación](Installation-es)). Si ejecuta `tokiwa serve` directamente en local,
`.env` no se carga automáticamente.

### Precauciones de escritura

- **Las listas y los diccionarios se escriben en JSON**: `TOKIWA_DETECTION__DISABLED_DETECTORS='["web.scanner_ua"]'`
- **No defina valores vacíos** (lo que significa una cadena vacía depende del ajuste). Un `TOKIWA_SERVER__SECRET_KEY=` vacío se trata como no definido y se usa la clave generada en `data_dir/secret.key`. Una clave definida debe tener al menos 32 caracteres; si es más corta, el servidor no arranca.
- Se recomienda pasar los secretos (claves de API, contraseñas) mediante variables de entorno y no en el YAML.

### Comprobar la configuración (erratas, valores efectivos)

Un ajuste mal escrito se ignora y ese ajuste conserva su valor por defecto. Para que lo note, al arrancar se registra como **WARNING**
lo siguiente (solo nombres y rutas, nunca valores):

- Claves desconocidas en el YAML (`llm.providr` → `did you mean llm.provider?`; las claves distinguen mayúsculas y minúsculas)
- Variables `TOKIWA_*` que no corresponden a ningún ajuste (`TOKIWA_LLM__PROVIDR`, o `TOKIWA_LLM_PROVIDER` con un guion bajo en lugar de dos)
- Un archivo indicado en `TOKIWA_CONFIG` que no existe o es un directorio (un bind mount de Docker crea un directorio si falta el archivo de origen)

Con `TOKIWA_STRICT_CONFIG=1` el servidor se niega a arrancar si encuentra alguno de estos problemas. Con `TOKIWA_ENV=prod` (el valor por defecto de la imagen Docker), solo los problemas del propio archivo de configuración (claves YAML desconocidas, un archivo de `TOKIWA_CONFIG` que no existe o es un directorio) rechazan el arranque por defecto (con `TOKIWA_STRICT_CONFIG=0` vuelve a ser solo un aviso). Los problemas de las variables de entorno `TOKIWA_*` siguen siendo avisos, porque CI y los Service de Kubernetes también añaden automáticamente variables de este tipo. Con `dev` / `test` el valor por defecto es solo avisar. Las
variables que usan Compose, el healthcheck y los scripts del laboratorio en lugar de los ajustes (`TOKIWA_BIND`,
`TOKIWA_HEALTHCHECK_URL`, ...) y las variables de contraseña del correo no se notifican. El registro de arranque de `tokiwa serve`
incluye además una línea INFO con el archivo de configuración leído, `data_dir`, la base de datos (contraseña oculta) y el proveedor LLM.

`tokiwa config show` muestra los valores efectivos y su origen (`env` / `file` / `default`, y `ui` para los valores guardados en la
interfaz con `--db`). Los secretos se muestran como `<set>`; se ocultan las contraseñas y consultas de las URL y la ruta de las URL de webhook.

```bash
tokiwa config show                       # todos los ajustes y su origen
tokiwa config show --changed -s llm      # solo los llm.* distintos del valor por defecto
tokiwa config show --db                  # incluye las sobrescrituras de LLM guardadas en la interfaz (ui)
tokiwa config show --check               # código de salida 1 si hay problemas (comprobación previa al despliegue)
docker compose -f deploy/compose.yaml exec tokiwa tokiwa config show
```

### Ejemplo de YAML

```yaml
# tokiwa.yaml
server:
  base_url: https://tokiwa.example.internal
llm:
  daily_budget_usd: 10
  output_language: ja
triage:
  min_severity_for_llm: high
response:
  protected_cidrs: ["127.0.0.0/8", "::1/128", "10.0.0.0/24"]
  default_ttl_minutes: 30
deception:
  labyrinth_enabled: true
```

## Principales opciones de configuración

### General, servidor y base de datos

| Clave | Por defecto | Descripción |
|---|---|---|
| `env` | `dev` | `dev` / `prod` / `test` (variable de entorno `TOKIWA_ENV`; la imagen Docker usa `prod`). Con `prod`, la documentación de la API no se publica por defecto y los problemas del archivo de configuración rechazan el arranque |
| `log_level` | `INFO` | Nivel de log |
| `server.host` / `server.port` | `0.0.0.0` / `8788` | Dirección y puerto de escucha |
| `server.base_url` | `http://localhost:8788` | URL que abren los usuarios (enlaces de las notificaciones, etc.) |
| `server.cors_origins` | `["http://localhost:5173"]` | Solo si la interfaz se sirve desde otro origen. No se usan cookies, así que el modo credentials está desactivado (el JWT va en la cabecera Authorization; #232) |
| `server.static_dir` | Ninguno | Interfaz compilada (`frontend/dist`). Si se indica, se sirve en `/` |
| `server.data_dir` | `./data` | Ubicación de los datos (clave de firma, etc.) |
| `server.secret_key` | Generada automáticamente | Clave de firma del inicio de sesión (JWT), de al menos 32 caracteres. Si no se define o está vacía, se genera y se guarda en `data_dir/secret.key` (permisos 0600). No se usa para cifrar las claves de API de LLM introducidas desde la interfaz (tienen su propio `data_dir/llm.key` desde el 2026-12-09), así que rotarla no obliga a introducirlas de nuevo |
| `server.token_ttl_minutes` | 720 | Tiempo de validez de la sesión iniciada |
| `auth.setup_code_required` | `true` | La configuración inicial (crear el primer administrador) exige el código de un solo uso que aparece en el log de arranque y en `data_dir/setup-code` |
| `server.max_body_bytes` | 1048576 (1 MiB) | Límite del cuerpo de la petición; si se supera, 413. Se aplica a toda la API salvo la ingesta (ingest) |
| `server.security_headers` | `true` | Añade CSP, `X-Frame-Options: DENY`, `nosniff` y `Referrer-Policy: no-referrer` a todas las respuestas. Use `false` solo si un proxy aplica su propia política o una UI personalizada no encaja con la CSP |
| `server.expose_docs` | automático | Si se publica la documentación de la API (`/api/docs`, `/api/openapi.json`) sin autenticación. Si no se define, no se publica con `env=prod` y sí en los demás casos. Si se escribe `true` / `false`, ese valor tiene prioridad |
| `server.max_ingest_body_bytes` | 33554432 (32 MiB) | Límite del cuerpo para `/api/v1/ingest/`. Un lote mayor recibe 413 y el Gate / agente **descarta** ese lote; súbalo junto con un `batch_size` mayor |
| `server.ingest_events_per_second` / `server.ingest_bytes_per_second` | 0 / 0 (sin límite) | Límite de ingesta **por token** (eventos/segundo, bytes/segundo; token bucket, por worker). Al superarlo: 429 + `Retry-After`. Desactivado por defecto (porque los agentes / Gates que se recuperan de una caída envían su búfer de golpe). Aunque un lote supere la ráfaga de una vez, se acepta en déficit y se hace esperar al emisor el tiempo de devolución (#231) |
| `server.ingest_burst_seconds` | 10 | Tamaño del bucket anterior (tasa × segundos) |
| `server.ingest_retry_after_seconds` | 30 | `Retry-After` (segundos) del 503 que devuelve la ingesta cuando no se puede escribir en la BD. Gate lee el `Retry-After` de un 429 / 503 (hasta 300 segundos) y espera (#171) |
| `auth.login_max_failures` | 5 | Tras este número de fallos de inicio de sesión para el mismo usuario + IP de origen, se rechazan los intentos durante un tiempo (429). 0 lo desactiva |
| `auth.login_max_failures_per_ip` | 30 | Límite de fallos desde una IP de origen con cualquier usuario (password spraying). 0 lo desactiva |
| `auth.login_lockout_minutes` | 15 | Ventana (minutos) de ambos límites; el bloqueo se levanta cuando los fallos antiguos salen de la ventana |
| `auth.password_hash_concurrency` | 4 | Hashes de contraseña (scrypt) calculados a la vez |
| `database.url` | `sqlite+aiosqlite:///./data/tokiwa.db` | Para PostgreSQL, `postgresql+asyncpg://user:pass@host/db` |
| `database.auto_upgrade` | false | Ejecuta las migraciones de esquema pendientes al arrancar (por defecto el servidor se detiene y espera a `tokiwa db upgrade`, para que haga antes una copia de seguridad). Una base de datos anterior al versionado se actualiza automáticamente en cualquier caso |

### LLM (`llm.*`)

Consulte [Configuración de LLM y costos](LLM-es). Principales: `provider`, `anthropic_api_key` (o la variable de entorno `ANTHROPIC_API_KEY`),
`openai_base_url` / `openai_api_key`, `model_fast` / `model_deep`, `daily_budget_usd`, `output_language`, `redaction.*`.

### Detección (`detection.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `disabled_detectors` | `[]` | ID de los detectores que se desactivan |
| `sigma_rule_dirs` | se resuelve a partir de la ubicación del paquete (`<repositorio>/rules/sigma` en el código fuente, `/app/rules/sigma` en la imagen Docker) | Ubicación de las reglas Sigma. No depende del directorio de trabajo. Si un directorio no existe se registra un ERROR al arrancar. Las rutas relativas se buscan en el directorio de trabajo y después en `backend/` |
| `dedup_window_seconds` | 300 | Ventana de tiempo para agrupar alertas idénticas (ventana deslizante desde el último acierto) |
| `dedup_max_merge_seconds` | 86400 | Pasados estos segundos (un día por defecto) desde la primera vez que se vio, la misma huella se convierte en una alerta nueva (0 = sin límite). La alerta nueva se vuelve a triar (una llamada al LLM desde medium) y se notifica de nuevo. Reducir la renotificación diaria de un ataque que continúa corresponde al lado de las notificaciones (efecto conocido) |
| `web.fingerprint_split` | none | Con `severity` / `signature`, las alertas web por firmas se separan por la severidad del acierto más grave / por firma (el reconocimiento y el ataque pasan a ser alertas distintas; habrá más alertas) |
| `llm_app_paths` | `/api/chat`, `/v1/chat/completions`, `/chat` | Rutas HTTP supervisadas para detectar inyección de prompts |
| `session_idle_timeout_seconds` | 1800 | Si no hay accesos durante este tiempo, se considera una sesión distinta |
| `campaigns_enabled` / `campaign_prefix_v4` / `campaign_prefix_v6` | true / 24 / 64 | Agrupa el tráfico del mismo prefijo hacia el mismo host con el mismo tipo de cliente en una campaña (ADR-0008). Se usa para deduplicar alertas web, correlacionar incidentes y agregar propuestas; nunca para la puntuación de IA |
| `asn_csv_files` / `asn_attribution` | sin definir / vacío | Visualización de ASN (issue #250). Las rutas de los CSV IP→ASN que usted coloca (formato IP2Location LITE ASN) y la línea de crédito que la UI muestra junto a los datos. TOKIWA no incluye ni descarga datos de ASN; la licencia de los datos es responsabilidad del operador. Si no se puede leer un archivo, el arranque continúa, se registra un ERROR y el ASN queda vacío. El ASN es solo de visualización: nunca se usa para correlación, para fusionar incidentes ni como base de una respuesta |
| `prefix_rotation_enabled` / `prefix_rotation_window_seconds` / `prefix_rotation_min_addresses` | true / 600 / 16 | Si dentro de la ventana aparecen este número o más de direcciones distintas del mismo /64 IPv6, se considera una rotación de direcciones (indicio de automatización) y se genera la detección `net.prefix_rotation` (low; medium con 4 veces el umbral cuando está activada; por defecto es modo de observación, info, véase la fila siguiente). Puede dar falsos positivos en un /64 que aloje muchos hosts (LAN corporativa, alojamiento compartido), así que suba el umbral o añádalo a una lista de permitidos. El `source.ip_prefix` del evento (IPv4 /24, IPv6 /64) lo añade el servidor y se descarta cualquier valor del emisor |
| `prefix_rotation_observe_only` | true | Modo de observación. Los umbrales no están medidos, así que por defecto todas las alertas de `net.prefix_rotation` son info (no abren incidente; sin propuesta ni triaje con LLM; la alerta se conserva). `details.severity_if_enforced` registra low / medium como habría sido y se añade la etiqueta `observe_only`. Póngalo en `false` (low / medium) cuando se sepa que los números encajan |
| `ai_agent_threshold` | 0.7 | Umbral de puntuación de IA para clasificar como agente de IA |
| `max_future_skew_seconds` | 120 | Cuánto puede adelantarse el reloj de un sensor. Los eventos con una fecha más futura reciben la hora de recepción, la etiqueta `clock_skew` y la etiqueta `ingest.original_timestamp` (la hora original); la entrada de auditoría `ingest.clock_skew` se escribe como máximo una vez por token cada 10 minutos. Las horas pasadas (eventos retrasados o reenviados) se conservan |
| `sensor_clock_window_seconds` | 600 | La ventana en la que se toma el máximo del desfase del reloj de cada sensor y dataset (hora del evento − hora de recepción). Lo usan `GET /api/v1/sensors/status` y la detección `sensor.clock_skew`. En memoria, por worker, y queda vacía tras un reinicio |
| `sensor_clock_alert_enabled` | true | Si se usa la detección de desfase de reloj `sensor.clock_skew` |
| `sensor_clock_alert_after_seconds` | 300 | Segundos desde que el desfase sigue superando `max_future_skew_seconds` hasta que se emite la alerta (el reloj del servidor) |
| `sensor_clock_alert_behind` | true | Si se emite también la dirección de retraso (el reloj va atrasado o la entrega se retrasa; el servidor no puede distinguir cuál) con severidad low. La dirección de adelanto es segura, así que siempre se emite |
| `token_monitor_enabled` / `token_monitor_window_seconds` | true / 300 | Vigilancia del comportamiento de cada token de ingesta (auditoría #40). Cuenta eventos, datasets e IDs de sensor por ventana y emite `sensor.token_anomaly` cuando un token se comporta distinto de lo habitual (sin IP de origen: no se propone ninguna respuesta) |
| `token_monitor_warmup_windows` | 12 | Ventanas que se observan antes de juzgar (solo aprendizaje hasta entonces). El estado está en memoria y se reaprende tras reiniciar |
| `token_monitor_spike_factor` / `token_monitor_min_events` | 10 / 1000 | Una ventana con al menos este múltiplo de la media y al menos este número de eventos es un "pico de volumen" (medium). Un agente que reenvía lo acumulado tras una caída también lo dispara: revise primero el agente. Un dataset nuevo (high para `gate.*` / `deception.*` desde un token sin el ámbito gate) y un ID de sensor nuevo se notifican como medium |
| `max_live_sessions` | 4096 | Número máximo de sesiones en memoria. Cuando se llena, se expulsan primero las sesiones de una sola petición con puntuación baja y al final las que tienen evidencia de IA, canario o señuelo. Muchas expulsiones generan un WARNING en el log (una avalancha de clientes de una sola petición puede reiniciar las características de una sesión); súbalo si aparece con la carga normal |
| `fp_suppress_hours` | 168 | Al marcar una alerta como falso positivo, las repeticiones del mismo hallazgo (misma regla, contenido coincidente, ruta e IP de origen) se suprimen durante este tiempo: se suman al contador de la alerta original, sin alerta nueva, triaje con LLM ni notificación. Una firma nueva o una severidad mayor alertan como siempre. 0 desactiva la supresión automática. Las supresiones se listan y levantan con la API `GET/POST /api/v1/alert-suppressions` |
| `allowlist_max_hours` | 720 | Duración máxima de una lista de permitidos que declara el CIDR de origen de un análisis de vulnerabilidades o una prueba de carga autorizados (la crea un administrador por API; la duración es obligatoria). Las alertas bajo una lista de permitidos solo se registran con severidad info y no pasan a triaje, notificación, incidentes ni propuestas de respuesta |
| `web.*` | — | Umbrales de las detecciones por tasa en tráfico web (ráfagas de errores, fallos de inicio de sesión, inundaciones, etc.) |
| `web.max_inspect_chars` / `web.inspect_tail_chars` / `web.max_params` / `web.max_headers` / `web.max_json_leaves` / `web.max_json_depth` / `web.max_multipart_parts` | 8192 / 4096 / 64 / 64 / 128 / 16 / 32 | Límites de inspección de las detecciones web por firmas. Los parámetros, cabeceras, valores JSON y partes multipart que superan un límite de cantidad no se descartan: se inspeccionan juntos. Cada valor se inspecciona con sus primeros `max_inspect_chars` caracteres más sus últimos `inspect_tail_chars` caracteres (entero si cabe en la suma) y lo que queda en medio no se inspecciona (evita desplazar la carga anteponiendo texto normal; con `inspect_tail_chars=0` solo se inspecciona el principio). Alcanzar un límite queda registrado en `details.inspection_truncated` de la alerta y en la etiqueta `inspection-truncated`; si lo que queda en medio parece relleno (un mismo carácter repetido, elementos vacíos de relleno), se genera `web.inspection_evasion` (low). El uso de CPU es proporcional a la longitud inspeccionada (aprox. 1 ms / KiB). Mantenga `gate.capture_field_chars` / `gate.capture_tail_chars` de Gate en estos valores o por encima |
| `web.inspect_custom_headers` / `web.extra_framing_headers` | true / `[]` | Las cabeceras propias de la aplicación (X-Tenant-Id y similares) también se revisan en busca de SQLi, XSS, recorrido de rutas e inyección de comandos. Las cabeceras de protocolo (Accept, Sec-*, If-*, contexto de trazas, etc.) se omiten; añada nombres a `extra_framing_headers` (un `*` final coincide con un prefijo) para omitir más. false recupera el comportamiento anterior (solo User-Agent, Referer, X-Forwarded-* y similares) |
| `web.max_decode_rounds` | 8 | Número máximo de pasadas de decodificación URL / HTML / JS por valor (contra codificaciones anidadas; se detiene en cuanto el valor deja de cambiar) |
| `web.header_count_low` / `web.header_count_medium` | 40 / 64 | Una solicitud con más líneas de cabecera que este valor genera `web.header_anomaly` con nivel low / medium (relleno de cabeceras para sacar de la captura las que necesita la detección). Los navegadores envían unas 10 a 25 líneas y cada CDN o balanceador añade algunas. Súbalo si lo activan solicitudes legítimas; 0 desactiva ese nivel |
| `web.api_signal_window_seconds` | 600 | Tiempo (segundos) durante el cual la detección débil de ataques a API (nombres de campo de privilegios) cuenta que "el mismo origen acaba de mostrar otra forma de ataque a API" |
| `web.nosql_operators` / `web.nosql_credential_fields` / `web.nosql_generic_severity` | 25 operadores / 18 nombres de tipo contraseña y token / low | Detección de inyección de operadores NoSQL (`$ne`, `$regex`, `$where`, etc.). Los operadores que se reconocen, los nombres de campo que se tratan como credenciales y la severidad cuando el operador aparece solo (low / medium). Los operadores también se usan en la sintaxis normal de REST, por lo que solos son low; combinados con un campo de credenciales o una ruta de tipo inicio de sesión pasan a high / medium |
| `web.mass_assignment_fields` / `web.mass_assignment_severity` | 15 nombres como role, isAdmin, permissions / low | Detección cuando el cuerpo o los parámetros de un POST / PUT / PATCH llevan un "campo que reescribe los propios privilegios" (mass assignment). Solo se mira el nombre del campo, así que las operaciones legítimas de una pantalla de administración también pueden dispararla; por defecto es low y sube a medium solo si la misma solicitud muestra otro indicio de ataque a API (como un operador NoSQL o una contaminación de prototipo) o el mismo origen lo mostró justo antes. Quite de la lista los nombres que use su propia API |
| `web.graphql_max_batch` / `web.graphql_max_aliases` | 20 / 15 | Umbrales del procesamiento por lotes en array de GraphQL (operaciones agrupadas en una solicitud) y del número de alias dados al mismo campo dentro de una operación. Al superarlos se genera `web.graphql_abuse` (high si las operaciones incluyen un inicio de sesión o similar; si no, medium). Detecta la técnica de meter intentos de inicio de sesión en una sola solicitud para evitar los límites de tasa. Los valores por defecto son estimaciones, no mediciones: ajústelos al tamaño de lote que usan realmente sus clientes |
| `web.redirect_params` / `web.redirect_trusted_hosts` | 24 nombres como next, redirect_to, returnUrl, continue / `[]` | Nombres de parámetro que se examinan en la detección de redirección abierta (`?next=//evil.example/` y similares) y hosts permitidos como destino de la redirección. El mismo host que el Host de la solicitud siempre se permite. Si un proxy inverso reescribe el Host, o el SSO devuelve a otro dominio por diseño, añada ese dominio a `redirect_trusted_hosts`. Un `url=` sin más no se examina por defecto (en cuadros de compartir y similares es normal que lleguen URL externas) |
| `web.host_allowed` | `[]` | Nombres de host que atiende esta aplicación (coincidencia exacta o dominio superior; p. ej. `example.com` incluye también `login.example.com`). Si se define, `web.host_header_poisoning` (envenenamiento del restablecimiento de contraseña, etc.) se genera cuando `Host` o `X-Forwarded-Host` tienen un valor fuera de la lista. Aunque esté vacía, se genera cuando una solicitud que llegó directamente a Gate (no a través de un proxy de confianza) declara en `X-Forwarded-Host` un nombre distinto del Host. Si el proxy de delante no está en `gate.trusted_proxies`, cuentan todas las solicitudes que pasan por él: configúrelo como proxy de confianza o enumere aquí sus propios nombres de host |
| `web.bola_window_seconds` / `web.bola_min_ids` / `web.bola_min_ids_mixed` / `web.bola_denied_statuses` | 300 / 30 / 12 / [403, 404] | Detección de la enumeración secuencial de ID (recorrer `/api/orders/1000` a `1059` en orden, probando el acceso a objetos ajenos = BOLA / IDOR). Si el mismo origen (campaña → sesión → IP, en ese orden) prueba ID distintos con la misma forma de URL dentro de la ventana (segundos) — `min_ids` o más en secuencia, o `min_ids_mixed` o más con 403/404 mezclados con éxitos —, se genera `web.bola` (medium; high si hay muchos 403. Pero high solo con sesión iniciada = con cabecera Cookie o Authorization; un acceso que Gate vio sin ninguna de las dos tiene la gravedad de `web.bola_unauthenticated_severity` (por defecto low); los eventos derivados de logs de acceso son medium como máximo). Los usuarios tras el mismo NAT cuentan como un solo origen. Los valores por defecto son estimaciones, no mediciones |
| `web.bola_unauthenticated_severity` | `low` | Gravedad de la enumeración de ID por un llamante que no envió ninguna cabecera de credencial (solo eventos de Gate; nunca high). `info` = organizaciones cuyas rutas enumerables son sobre todo catálogos públicos (no abre incidente), `low` = por defecto, `medium` = organizaciones con APIs que devuelven datos personales sin inicio de sesión (URL de facturas secuenciales y otros IDOR sin autenticación) |
| `web.bola_exclude_path_regex` / `web.bola_max_tracked` | `""` / 4096 | URL que `web.bola` no cuenta (expresión regular, sin distinguir mayúsculas; excluya lugares que se recorren en secuencia con normalidad, como el rastreo de un catálogo público) y número máximo de pares (origen, forma de URL) que se guardan en memoria |
| `web.upload_dangerous_extensions` | 27, como la familia php, phtml, phar, la familia jsp, la familia asp/aspx, cfm, shtml | Extensiones (sin punto, en minúsculas) que se consideran "ejecutables por el servidor" en la subida de archivos (nombres de archivo multipart). `shell.php`, `a.jpg.phtml`, `a.php.jpg`, `.htaccess` y similares generan `web.dangerous_upload` (high). Si un gestor de archivos para desarrolladores coloca legítimamente archivos como `Default.aspx`, quite esa extensión |

### Triaje y correlación (`triage.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `auto_triage` | true | Triaje automático de las alertas con el LLM |
| `min_severity_for_llm` | `medium` | Severidad mínima para enviar al LLM |
| `escalate_confidence_below` | 0.6 | Si la confianza del modelo rápido es inferior a este valor, se pasa al modelo profundo |
| `escalate_severity` | `high` | A partir de esta severidad, se usa el modelo profundo |
| `max_concurrent` | 4 | Número de triajes simultáneos |
| `incident_window_minutes` | 60 | Ventana de tiempo para agrupar alertas en un mismo incidente |
| `max_evidence_events` | 25 | Número máximo de eventos de evidencia que se pasan al LLM |
| `evidence_block_chars` / `evidence_event_max_chars` | 40000 / 4000 | Presupuesto de caracteres para el conjunto de eventos de evidencia que se pasan al LLM y límite por evento. El presupuesto se reparte equitativamente por número de eventos, de modo que un evento inflado por nombres de cabecera o similares no recorta el path / query / body de los demás. Un evento que no cabe queda fuera del prompt y también de los ID de evidencia que el LLM puede citar. Se reduce automáticamente si el límite de entrada del gateway es pequeño |
| `campaign_min_ips` | 4 | Si la evidencia muestra este número de direcciones de una campaña, un bloqueo, etc. se propone una sola vez para el prefijo (nunca se aprueba automáticamente) |
| `sweep_max_per_run` / `sweep_interval_seconds` | 20 / 60 | Cuántas alertas sin veredicto (reinicio, parada a mitad del triaje) se recogen por ejecución, de mayor a menor gravedad, y con qué frecuencia (0 = desactivado). La cola aparece como `triage_backlog` en `/api/v1/system/info` |
| `block_requires_corroboration` / `corroboration_window_hours` | true / 24 | Una propuesta `block_ip` (del LLM o del veredicto por reglas) necesita corroboración: un disparo de engaño / canario de IA, un veredicto de actor `automated_scanner` o `ai_agent`, o alertas de ataque en **dos o más rutas distintas** (route key). Sin ella la propuesta pasa a `rate_limit` y su motivo dice «sin corroboración» (un analista aún puede crear un bloqueo a mano). El número de alertas o de reglas no cuenta como corroboración. Las rutas se cuentan con las alertas del origen (o de las direcciones de la campaña) de las últimas `corroboration_window_hours` horas y las del incidente. `false` restaura «una alerta crítica basta para `block_ip`» |
| `no_proposal_cidrs` | `[]` | Rangos de origen (lista de CIDR / IP) que se detectan y registran pero **nunca reciben propuesta de respuesta**. Vacío por defecto: un origen interno puede ser un movimiento lateral real, así que RFC 1918 no se excluye salvo que lo indique. Los analistas pueden proponer a mano |

### Acciones de respuesta (`response.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `auto_approve_enabled` / `auto_approve_actions` | false / `[]` | Aprobación automática (requiere ambos ajustes) |
| `auto_approve_llm_proposals` | false | Con `true`, las propuestas del LLM (`proposed_by=llm`) también pueden aprobarse automáticamente. Por defecto esperan a una persona |
| `auto_approve_cooldown_minutes` | 1440 | Tras rechazar o revertir una persona una acción, el mismo tipo + objetivo no se aprueba automáticamente durante estos minutos (0 lo desactiva) |
| `default_ttl_minutes` / `max_ttl_minutes` | 60 / 10080 | TTL por defecto y máximo |
| `protected_cidrs` | `127.0.0.0/8`, `::1/128` | Rangos que nunca serán objetivo |
| `shared_cidrs` | `100.64.0.0/10`, RFC 1918, `fc00::/7` | Rangos que pueden compartir muchos usuarios (NAT de operador, NAT corporativo, proxies). Las acciones sobre un objetivo que se solapa nunca se aprueban automáticamente y llevan una advertencia (una persona puede aprobarlas). No se incluyen rangos de CDN / nube: añada los rangos publicados vigentes del proveedor si los necesita |
| `gate_silence_minutes` / `enforcement_grace_seconds` | 10 / 60 | Un Gate que dejó de obtener la política genera `sensor.gate_silent`; un Gate que sigue respondiendo 2xx/3xx a un origen bloqueado tras este número de segundos genera `response.block_not_enforced` (0 = desactivado) |
| `protect_server_addresses` | true | Protege las IP del propio servidor |
| `block_private_targets` | false | Prohíbe usar direcciones privadas como objetivo (protección de la red de administración) |
| `default_rate_limit_rpm` / `default_tarpit_delay_ms` | 60 / 2000 | Valores por defecto de la limitación de tasa y del tarpit |
| `nftables_enabled` | false | Bloqueo mediante nftables |
| `webhook_urls` / `webhook_allowed_hosts` / `webhook_block_private` | `{}` / `[]` / true | Destinos de los webhooks como acción de respuesta y protección contra SSRF |

### Engaño (`deception.*`) e inteligencia (`intel.*`)

Consulte [Engaño (Mirage)](Deception-es) e [Inteligencia de vulnerabilidades](Threat-Intel-es).

| Clave | Por defecto | Descripción |
|---|---|---|
| `deception.gate_derive_key` | sin definir | Si se define, los valores de honey tokens y canarios se quitan de la política del Gate y es el Gate quien los deriva (auditoría #233). Hexadecimal, de al menos 16 bytes. Pase el mismo valor **al servidor y a todos los Gate**, por variable de entorno o con `TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE`. Mientras no esté definida, el registro de arranque y `/api/v1/health` avisan |
| `deception.gate_derive_old_keys` | sin definir | Claves antiguas (separadas por comas o espacios). Solo en el servidor. Sigue detectando los valores entregados antes de una rotación |
| `deception.canary_styles` | `["instruction", "discovery"]` | Tipos de texto oculto que se usan. `instruction` = dirigido a agentes de IA (seguirlo es prueba casi segura de una IA); `discovery` = nota de desarrollo que no pide nada (su uso es high y por sí solo no prueba que sea una IA). Variable de entorno: `TOKIWA_DECEPTION__CANARY_STYLES` (lista JSON). Véase [Engaño](Deception-es) |
| `deception.canary_per_response` | true | Cambiar en cada respuesta el tipo, la redacción y el valor del texto oculto que se inserta en el HTML, de modo que un valor usado lleve a la respuesta en la que se leyó. false para un único texto y valor fijos (por ejemplo, si se vigilan los cambios de las páginas). Los valores entregados antes se detectan en ambos casos. Véase [Engaño](Deception-es) |
| `deception.html_injection_exclude_paths` | `[]` | Prefijos de ruta que nunca reciben el texto oculto (`/docs/` = un directorio, `/feed` = un prefijo de texto; empiece por `/`; sin `*`, `?`, `#` ni espacios; `/` solo se rechaza). Se compara con la ruta normalizada por Gate; una página coincidente no se reescribe ni se almacena en memoria. "Excluir solo a los rastreadores" no existe a propósito (un User-Agent es solo una afirmación). Variable de entorno `TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS` (lista JSON) |
| `deception.link_preview_passive` | true | Tratar como «pasivo» (medium, sin tomarse como prueba de una IA) un disparo de señuelo / honeytoken / laberinto cuya única evidencia es la URL (ruta, consulta) cuando lo obtuvo, sin `Sec-Fetch-*`, un User-Agent que se presenta como bot de vista previa. El User-Agent es una afirmación del cliente, que puede así bajar un disparo de critical a medium. false = comportamiento anterior (critical) |

### Gate (`gate.*`) y Agent (`agent.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `gate.upstream` | `http://127.0.0.1:3000` | Destino del reenvío |
| `gate.listen_host` / `gate.listen_port` | `0.0.0.0` / 8080 | Dirección y puerto de escucha |
| `gate.server_url` | `http://127.0.0.1:8788` | Servidor de TOKIWA |
| `gate.server_ca_file` / `gate.verify_tls` | Ninguno / true | PEM de la CA que emitió el certificado del servidor (se confía solo en ella en lugar de en las CA públicas; Gate no lee `SSL_CERT_FILE`) / si se verifica el certificado (false solo para pruebas) |
| `gate.server_client_cert` / `gate.server_client_key` | Ninguno | Certificado y clave de cliente para TLS mutuo (la clave puede omitirse si está en el mismo PEM) |
| `gate.policy_public_key` / `gate.policy_public_key_file` | Ninguno | Fija la clave de firma de políticas del servidor (`ed25519:...`; varias separadas por comas, una clave por línea en el archivo). Si se define, se rechazan las políticas sin firma o con otra clave. Se obtiene con `tokiwa gate policy-key`. Si añade `mldsa65:<huella>`, se exigen **las dos** firmas, Ed25519 y ML-DSA-65 (híbrido) |
| `gate.allow_insecure_server` | false | Silencia la advertencia al iniciar por usar `http://` en texto plano hacia una dirección que no es loopback (o `verify_tls=false`) (con `TOKIWA_STRICT_CONFIG=1` normalmente no arranca). Solo si el trayecto es privado (red de compose, VPN) |
| `gate.ingest_token` | Ninguno | Token de API (ámbito: ingest + gate) |
| `gate.token_file` | Ninguno | Archivo con el token de API. Se relee cuando cambia y tras un 401 (sin reiniciar al rotar). Tiene prioridad sobre `ingest_token` si se puede leer |
| `gate.capture_body_bytes` | 4096 | Número de bytes iniciales del cuerpo que se capturan |
| `gate.capture_field_chars` / `gate.capture_tail_chars` | 8192 / 4096 | Número de caracteres iniciales / finales que se conservan en rutas, consultas y valores de cabeceras (y en el cuerpo). Lo que queda en medio se omite, y la cantidad omitida se registra en la etiqueta `gate:truncated` y en el label `gate.truncated`. Manténgalos iguales al rango de inspección del servidor (`detection.web.max_inspect_chars` / `inspect_tail_chars`). Es independiente de `llm.redaction.max_field_chars` |
| `gate.capture_omit_fields` | `[]` | **Nombres de los campos cuyo valor no se guarda** (p. ej. `["name","tel","address"]`). Indique los campos de su aplicación que contienen nombres, teléfonos, direcciones, etc., tal como se llaman en formularios, consultas, JSON y multipart. En los eventos solo quedan el nombre y la forma del valor (`[REDACTED:field:le16:digit-symbol]`); la solicitud reenviada al destino no cambia. No se distinguen mayúsculas, `_` ni `-`, y `address` incluye los campos que contiene. Escrituras como `user[tel]` o `na*` dan error al iniciar. Los valores con forma de ataque se conservan para la detección. Los límites están en [Tratamiento de datos](Data-Handling-es) |
| `gate.credential_ref_key` | sin definir | Si se define, el Gate añade al evento una **referencia con clave** a la credencial de la solicitud (cookie de sesión, `Authorization`, clave de API) y el servidor puede evaluar por separado a los usuarios que comparten una IP (el valor en sí no se envía). Para sitios en los que muchas personas usan el mismo script detrás de un NAT. Hexadecimal, al menos 16 bytes: genere **una clave propia** con `tokiwa gate derive-key` y pásela por variable de entorno o `TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`. Dé la misma clave a **todos los Gate** situados delante del mismo sitio y **no se la dé al servidor** (se rechaza el valor de `deception.gate_derive_key`). La referencia es un seudónimo que vincula las solicitudes de una persona; vea también [Tratamiento de datos](Data-Handling-es) |
| `gate.credential_ref_cookies` | `[]` | Más nombres de cookies de sesión para esta función (p. ej. `["my_session"]`). `PHPSESSID`, `JSESSIONID`, `sessionid`, `connect.sid` y otras ya vienen incluidas. No indique una cookie cuyo valor cambie con cada respuesta |
| `gate.trust_forwarded_for` | false | Confiar en `X-Forwarded-For` |
| `gate.max_request_headers` | 100 | Las solicitudes con más líneas de encabezado reciben 431 en lugar de reenviarse (0 = sin límite) |
| `gate.max_request_header_bytes` | 65536 (64 KiB) | Las solicitudes cuyos encabezados superan este tamaño total (nombres, valores y 4 bytes por línea) reciben 431 en lugar de reenviarse (0 = sin límite). Súbalo si se rechazan solicitudes legítimas con cookies grandes |
| `gate.forward_client_headers` | `[]` | Encabezados que normalmente se eliminan (`X-Real-IP`, `Forwarded`, `CF-Connecting-IP`, `X-Original-URL`, ...) y que se pasan sin cambios al upstream (solo los que añade un proxy de confianza situado delante) |
| `gate.protected_paths` | `[]` | Archivos reales del upstream que nunca deben servirse (un `/.env` o `/.git/` real, etc.). Una ruta exacta o un prefijo que termina en `*` (`["/.env", "/.git/*"]`). Gate responde 404 por sí mismo a la solicitud coincidente y a sus variantes de escritura (un cliente bloqueado o limitado recibe el mismo 403 / 429 que en otras rutas), y nunca la reenvía al upstream. Independiente de la política del servidor. Una entrada que coincida con todo el sitio, como `/` o `/*`, se avisa y se ignora (con `TOKIWA_STRICT_CONFIG=1` se rechaza el arranque) |
| `gate.not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` | `404` / sin definir / sin definir / `{}` | El operador decide la respuesta para las rutas protegidas (`protected_paths`) y el 404 genérico de deceive (para parecerse al 404 del upstream). Estado 200 o 400-499 (sin 3xx); archivo de cuerpo de hasta 64 KiB; cabeceras: cualquiera salvo `Set-Cookie`, hop-by-hop, `Content-Length`, `Content-Type`, `Content-Encoding`, `Date` y la familia `Cache-Control`. Un valor inutilizable o un archivo ausente / vacío / demasiado grande **impide el arranque**. Todo sin definir = el 404 integrado de siempre. Local de Gate (no forma parte de la política del servidor). La diferencia de tiempo de respuesta sigue existiendo (sin medir) |
| `gate.cdn_no_store` | false | Para cuando hay una CDN delante de Gate. En las respuestas a las que el propio Gate añade `Cache-Control: no-store` (el 403 de bloqueo, el 404 de deceive, señuelos, el 502 por fallos del upstream, etc.) añade también `CDN-Cache-Control: no-store` y `Surrogate-Control: no-store` (para configuraciones de CDN que sobrescriben `Cache-Control`). No se añaden cuando el señuelo tiene su propio `Cache-Control`. Sin CDN, estas cabeceras llegan al usuario y dan una pista de que la respuesta viene de Gate, por lo que el valor por defecto es false |
| `gate.tarpit_max_concurrent` / `gate.tarpit_max_per_client` | 256 / 8 | Máximo de solicitudes retenidas a la vez por el tarpit (en total / por IP). Las que excedan reciben 429. 0 = sin límite |
| `gate.trusted_proxies` | `[]` | Pares cuyo `X-Forwarded-For` se lee (IP / CIDR del LB / CDN delante). Vacía mantiene el comportamiento anterior (se confía en todos) con advertencia |
| `gate.body_idle_timeout_seconds` / `gate.body_total_timeout_seconds` | 15 / 120 | Pausa máxima / tiempo total del cuerpo de la solicitud. Por encima: 408. 0 = sin límite |
| `gate.max_requests_per_client` | 64 | Solicitudes en curso por IP de origen. Por encima: 429. 0 = sin límite. Detrás de un LB requiere `trust_forwarded_for` + `trusted_proxies` (si no, todos comparten una dirección) |
| `gate.inflight_report_seconds` / `gate.inflight_report_max_per_minute` | 15 / 30 | Segundos tras los cuales una solicitud cuya respuesta no termina se notifica una sola vez, antes de que acabe, como `gate.health` (etiqueta `gate:in_progress`), y el máximo por minuto (0 segundos lo desactiva; 0 en el máximo = sin límite). `inflight` en `/__tokiwa/health` muestra el número de solicitudes en curso y los segundos de la más antigua |
| `gate.spool_max_mb` / `gate.spool_dir` | 256 / Ninguno (`<server.data_dir>/gate-spool-<sensor_id>`) | Límite (MiB; 0 = solo memoria) y ubicación del disco donde se guardan, durante una caída del servidor, los eventos pendientes de envío que superan la mitad de la cola en memoria (`--max-queue`). Tras la recuperación se envían de más antiguo a más reciente |
| `gate.persist_policy` / `gate.policy_cache_file` / `gate.policy_cache_max_age_hours` | true / ninguno (`<server.data_dir>/gate-policy-<sensor_id>.json`) / 168 | Guarda la política obtenida y la aplica al iniciar si el servidor no responde |
| `gate.server_degraded_after_minutes` | 2 | Cuando el servidor pasa estos minutos sin confirmar la política, el estado de Gate (el cuerpo dirigido a operadores) pasa a `degraded` (HTTP sigue en 200). 0 lo desactiva |
| `agent.server_url` | `http://127.0.0.1:8788` | Servidor de TOKIWA |
| `agent.ingest_token` | Ninguno | Token de API (ámbito: ingest) |
| `agent.interval_seconds` | 10 | Intervalo de recopilación del sensor de host |
| `agent.nginx_json_logs` / `caddy_json_logs` / `suricata_eve_logs` / `zeek_log_dirs` | `[]` | Logs que se ingieren |
| `agent.verify_tls` | true | Verificar el certificado TLS del servidor |
| `agent.send_cmdline` | false | Enviar la línea de comandos de los procesos (los secretos se enmascaran antes del envío, pero el enmascarado es heurístico). Por defecto solo se envían nombre, ejecutable y usuario. Los detectores y las reglas Sigma incluidos no usan la línea de comandos. Póngalo en true si usa reglas Sigma propias (`process.cmdline`), la coincidencia de honeytokens en la línea de comandos o la pantalla de investigación |
| `agent.max_connections_per_cycle` | 1000 | Conexiones nuevas enviadas por ciclo (el exceso pasa al ciclo siguiente) |
| `agent.log_timezone` | ninguno | Zona horaria de las horas de log sin desplazamiento (`Asia/Tokyo`, `+09:00`, `UTC`). Sin configurar: UTC con aviso |
| `agent.health_report_seconds` | 300 | Intervalo mínimo para informar de líneas / horas ilegibles (evento `agent.health`) |
| `agent.persist_positions` / `agent.positions_file` | true / ninguno (`<server.data_dir>/agent-positions-<sensor_id>.json`) | Guarda hasta dónde se leyó cada log tras un envío correcto y continúa desde ahí tras un reinicio (no se pierden líneas escritas mientras estaba detenido). También guarda el tamaño del archivo y el hash de los primeros 4 KiB (un archivo en el formato antiguo se sigue leyendo tal cual) |
| `agent.retry_after_max_seconds` | 120 | Límite superior del tiempo de espera del `Retry-After` (segundos o HTTP-date) que el servidor añade a un 429 / 503. Sin la cabecera, retroceso exponencial como antes |
| `agent.poison_after_failures` | 3 | Tras cuántos ciclos seguidos fallando el mismo lote con un 5xx (salvo 502/503/504) se divide en dos para buscar el evento responsable. El «evento venenoso» encontrado se **descarta** (no se aparta en disco), y solo se informa de su ID, tipo, dataset y tamaño en `agent.health`. 0 = no dividir |
| `agent.log_stats_seconds` | 60 | Intervalo con el que se envían, como `agent.health` (`health.type=stats`), el número de líneas por fuente de log, el número de errores, los bytes no leídos y el retraso. 0 = no enviar |
| `agent.heartbeat_seconds` | 60 | Cuando pasan estos segundos sin nada que enviar (sin que el servidor acepte nada), se envía un `POST /api/v1/ingest/heartbeat` sin cuerpo para avisar al servidor de que sigue vivo (para que `system.sensor_silent` distinga un sensor «tranquilo» de uno «detenido»). No se envía mientras el envío está detenido (fallos, durante `Retry-After`). 0 = no enviar. Un servidor antiguo responde 404, y se vuelve a comprobar cada hora |
| `agent.log_catchup_max_polls` | 20 | Cuando un log tiene datos sin leer, el máximo de veces que sigue leyendo sin esperar `log_poll_seconds` (espera mientras el envío está atascado). 0 = esperar siempre |
| `agent.log_lag_alert_bytes` | 67108864 (64 MiB) | Cuando se informa de un retraso del log (tamaño del archivo − posición de lectura) igual o superior a este valor, se genera la detección `sensor.log_lag` (lado servidor). 0 = desactivado |

### Retención de datos y capacidad (`retention.*`)

Los datos que superan su período de retención se **borran automáticamente por defecto** (#80). `0` significa sin límite. Una explicación detallada, el dimensionamiento y las notas sobre la primera ejecución están en «13. Dimensionamiento y retención» de la [guía de despliegue y operación](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) (los valores por defecto son estimaciones iniciales; ajústelos a su operación).

| Clave | Por defecto | Descripción |
|---|---|---|
| `retention.enabled` | true | Interruptor de toda la purga periódica |
| `retention.events_days` | 30 | Días de conservación de los eventos (se borran los que tienen tanto `timestamp` como `ingested_at` antiguos) |
| `retention.events_body_days` | 0 | Vacía el cuerpo en bruto, las cabeceras y `raw` de los eventos con más de estos días (0 = desactivado; la fila se conserva) |
| `retention.actor_sessions_days` | 30 | Sesiones de actor |
| `retention.llm_calls_body_days` / `retention.llm_calls_days` | 7 / 90 | Días tras los que se vacían los cuerpos de `llm_calls` / se borra la fila en sí |
| `retention.alerts_days` / `retention.incidents_days` | 180 / 180 | Alertas / incidentes cerrados |
| `retention.audit_days` | 0 | Registro de auditoría. **No se borra por defecto**. No se acorta ni siquiera cuando falta espacio |
| `retention.deception_trips_days` / `retention.access_log_days` | 0 / 0 | Historial de activaciones / registro de lecturas (no se borran por defecto) |
| `retention.interval_minutes` | 60 | Intervalo de la purga |
| `retention.initial_delay_minutes` | 60 | Espera tras el arranque del proceso hasta la primera purga. Durante este tiempo solo se registra en el log el número de filas previstas para borrar |
| `retention.batch_size` / `retention.pause_ms` / `retention.max_run_seconds` | 1000 / 50 / 600 | Filas borradas cada vez / espera entre lotes / tiempo límite de una ejecución |
| `retention.pressure_free_percent` | 10 | Cuando el espacio libre baja de este valor, se pasa a la retención corta de `retention.pressure_*` (se recortan primero los cuerpos) |
| `retention.pressure_events_days` / `retention.pressure_events_body_days` / `retention.pressure_actor_sessions_days` | 7 / 1 / 7 | Eventos, cuerpos de eventos y sesiones cuando falta espacio |
| `retention.pressure_llm_calls_body_days` / `retention.pressure_llm_calls_days` | 1 / 30 | `llm_calls` cuando falta espacio |
| `retention.max_db_mb` | 0 (desactivado) | Límite superior del tamaño de la BD (MiB). Con PostgreSQL la aplicación no ve el espacio libre del disco, así que configure esto o `disk_path` |
| `retention.disk_path` | ninguno | Ruta cuyo espacio libre se mide (por defecto, el directorio del archivo SQLite) |
| `retention.degraded_free_percent` | 5 | Cuando el espacio libre baja de este valor, **modo degradado**: los eventos nuevos se guardan sin el cuerpo en bruto, las cabeceras ni `raw`, y reciben la etiqueta `storage_degraded` (la detección y las alertas continúan; 0 = desactivado) |
| `retention.ready_ingest_window_seconds` / `retention.ready_ingest_min_requests` / `retention.ready_ingest_failure_ratio` | 300 / 5 / 0.2 | La ventana de tiempo, el mínimo de solicitudes y el umbral con los que `GET /api/v1/health/ready` mira la tasa de fallos de la ingesta |

Las evidencias de incidentes abiertos, respuestas propuestas o activas y activaciones de Deception no se borran con ningún ajuste.

### Automonitorización (`selfmon.*`)

Los problemas del propio TOKIWA (un sensor callado, el presupuesto del LLM, una cola de triaje) se convierten en alertas internas `system.*` (#79). Una explicación detallada, los límites y la configuración de Prometheus están en «14. Métricas que vigilar y automonitorización» de la [guía de despliegue y operación](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md). Los valores por defecto son estimaciones iniciales (todavía no hay datos de operación real). Las alertas `system.*` se notifican a todos los canales habilitados, sea cual sea la severidad mínima del canal (`notify.system_alerts_ignore_min_severity`).

| Clave | Por defecto | Descripción |
|---|---|---|
| `selfmon.enabled` | true | Interruptor de todo el trabajo de automonitorización (cada `selfmon.check_interval_seconds`, a partir de 3 minutos tras el arranque) |
| `selfmon.check_interval_seconds` | 60 | Intervalo del trabajo (mínimo 10) |
| `selfmon.silence_minutes` | 15 | `system.sensor_silent` (medium) si un token `ingest` / `gate` que se ha usado al menos una vez no se usa durante este tiempo. 0 = desactivado |
| `selfmon.silence_horizon_hours` | 24 | Un token callado durante más tiempo que esto se considera retirado y no se informa (0 = sin límite) |
| `selfmon.silence_exclude` | ninguno | Tokens cuyo silencio no se informa (una lista de patrones fnmatch de nombre o de IDs) |
| `selfmon.budget_thresholds` | [0.5, 0.8, 1.0] | Proporciones del costo de las últimas 24 horas respecto a `llm.daily_budget_usd`. Un `system.llm_budget` (50 % info, 80 % medium, 100 % high) cuando se cruza una hacia arriba. Vacío = desactivado |
| `selfmon.budget_rearm_margin` | 0.05 | Un umbral ya informado no se rearma hasta que la proporción baje de «umbral − este valor» (para que no se dispare repetidamente cuando la proporción oscila) |
| `selfmon.backlog_alert_count` / `selfmon.backlog_alert_age_minutes` | 100 / 30 | `system.triage_backlog` (medium) cuando las alertas pendientes de evaluar llegan a este número, o la más antigua llega a estos minutos. 0 desactiva esa condición |
| `selfmon.backlog_rearm_ratio` | 0.5 | No se rearma hasta que ambos bajen de este múltiplo de sus umbrales |

### Notificaciones (`notify.*`) y copiloto (`copilot.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `notify.default_webhook_url` | Ninguno | Webhook por defecto, utilizable sin registrarlo en la interfaz |
| `notify.default_min_severity` | `high` | Severidad mínima del webhook por defecto |
| `notify.system_alerts_ignore_min_severity` | true | Notifica las alertas de automonitorización (`system.*`, sin IP de origen) a todos los canales habilitados, sea cual sea la severidad mínima del canal (un sensor callado no genera alertas propias). false: siguen la severidad mínima del canal como las demás alertas |
| `notify.public_ui_url` | Ninguno | Destino de los enlaces a la interfaz incluidos en las notificaciones |
| `notify.language` | `both` | Idioma de las notificaciones |
| `notify.dedup_minutes` | 10 | Tiempo durante el que se suprimen las notificaciones idénticas |
| `notify.max_per_minute` / `notify.max_concurrent_sends` | 20 / 4 | Por canal, mensajes de alerta / incidente por minuto (el resto se envía como un resumen un minuto después; las solicitudes de aprobación quedan exentas; 0 = sin límite) y envíos simultáneos |
| `notify.include_summary` | false | Incluir en las notificaciones el texto escrito por el LLM (resúmenes de incidentes, motivos de las acciones), marcado como no verificado y sin URL (#229) |
| `notify.include_source_ip` | true | Incluir en las notificaciones las IP de origen y los objetivos IP / CIDR de las acciones (false muestra `(hidden)`) |
| `notify.allowed_hosts` / `notify.block_private_destinations` | `[]` / true | Restricción de destinos (protección contra SSRF) |
| `notify.smtp_password_envs` | `[]` | Nombres de variables de entorno adicionales permitidos como `password_env` del correo (por defecto se permiten `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*`) |
| `notify.smtp_allowed_hosts` / `notify.smtp_block_private` | `[]` / false | Restricción de destinos SMTP (rechazar direcciones privadas está desactivado por defecto porque los relés internos son habituales) |
| `notify.smtp_allow_plaintext_auth` | false | Permitir la autenticación SMTP sin TLS |
| `notify.outbox_enabled` | true | Conserva en la BD las solicitudes de aprobación que no llegaron y las reenvía (false = solo un aviso en el log, como antes) |
| `notify.outbox_give_up_hours` | 24 | Tiempo hasta que se abandona el reenvío y la fila se marca como `failed` |
| `notify.outbox_initial_backoff_seconds` / `notify.outbox_max_backoff_seconds` | 30 / 3600 | Intervalo inicial de reenvío (que después se duplica cada vez, con una variación de ±20 %) y su límite superior |
| `notify.outbox_retention_days` | 30 | Días hasta que se borran las filas enviadas, abandonadas y canceladas |
| `notify.proposal_group_seconds` | 60 | Durante estos segundos tras la primera, las solicitudes de aprobación de la misma campaña (o del incidente si no hay) se envían juntas en un solo mensaje (0 = sin agrupar; el valor por defecto es provisional) |
| `copilot.enabled` | true | Copiloto |
| `copilot.tier` | `deep` | Nivel (tier) del modelo que se usa |
| `copilot.max_tool_iterations` | 8 | Número máximo de usos de herramientas por pregunta |
| `copilot.min_role` | `analyst` | Rol mínimo para crear conversaciones y enviar mensajes (`viewer` / `analyst` / `admin`). Una pregunta puede hacer hasta 8 llamadas de nivel deep contra el presupuesto diario común, así que por defecto se excluye a viewer |
| `copilot.messages_per_minute` | 6 | Límite de mensajes por minuto y usuario (0 = sin límite). Al superarlo, la API responde 429 |
| `copilot.messages_per_day` | 0 | Límite de mensajes por día y usuario (desde las 00:00 UTC; 0 = sin límite). Se cuenta a partir de los mensajes guardados, así que vale entre workers y reinicios. Al superarlo, la API responde 429 |
| `copilot.link_allowed_domains` | `.nvd.nist.gov` `.cve.org` `.cve.mitre.org` `.attack.mitre.org` `.cwe.mitre.org` `.capec.mitre.org` `.cisa.gov` `.jvn.jp` `.osv.dev` `.first.org` | Dominios cuyos enlaces https en las respuestas se pueden pulsar. `example.com` es solo ese host; `.example.com` es ese dominio y todos sus subdominios (mismo formato que `notify.allowed_hosts`). Un administrador puede sobrescribirlo en tiempo de ejecución desde la pantalla del Copiloto (la sobrescritura tiene prioridad; «Restablecer valores por defecto» vuelve a este valor) |
| `copilot.block_tool_result_urls` | true | Un enlace a una URL que apareció en un resultado de herramienta (telemetría) de la misma conversación no se puede pulsar, aunque esté en un dominio permitido |

Todas las opciones están en `backend/src/tokiwa/config.py`. Para un ejemplo para Docker, consulte `.env.example` en la raíz del repositorio.
