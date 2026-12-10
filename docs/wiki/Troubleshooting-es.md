> 🌐 [日本語](Troubleshooting) · [English](Troubleshooting-en) · [中文](Troubleshooting-zh) · **Español**

# Solución de problemas

## Arranque e inicio de sesión

**Al abrirlo en el navegador da 404 / solo se ve la API**
La interfaz no está compilada o no se ha configurado desde dónde servirla. Tras `cd frontend && npm run build`,
arranque el servidor con `TOKIWA_SERVER__STATIC_DIR=../frontend/dist`. Durante el desarrollo también puede usar `make dev` (la interfaz en :5173).
En la imagen Docker, compruebe que no haya sobrescrito `TOKIWA_SERVER__STATIC_DIR` (por defecto `/app/frontend/dist`).

**Aparece la pantalla de inicio de sesión en lugar de la de registro del administrador en el primer arranque**
La pantalla de configuración inicial del administrador (/setup) solo se muestra hasta que ese servidor se haya configurado una vez (después no vuelve a aparecer aunque se borren todos los usuarios). Compruebe primero el estado.

```bash
curl -s http://localhost:8788/api/v1/auth/status
```

- `{"setup_required":false,...}` → la base de datos ya tiene un usuario (quedan datos de una configuración anterior).
  Inicie sesión con esa cuenta, bórrela con "Restablecer todo" más abajo o cree otro administrador como se indica arriba.
- `{"setup_required":true,...}` → vuelva a abrir `http://localhost:8788/` en el navegador. Las versiones anteriores de la interfaz se quedaban
  en la pantalla de inicio de sesión al abrir `/login` directamente, aunque hiciera falta la configuración inicial (ahora redirige a /setup).
- Sin conexión → el servidor no está en marcha (`cd backend && uv run tokiwa serve`). Las versiones anteriores de la interfaz también mostraban
  la pantalla de inicio de sesión cuando la API no respondía (ahora muestra **Cannot reach the server** (No se puede conectar con el servidor)).

**La pantalla de configuración dice "missing or wrong setup code"**
Para crear el primer administrador hace falta el código de un solo uso que el servidor escribe al arrancar en su log y en `data/setup-code` (`/data/setup-code` en Docker).
Abra la URL de la línea `TOKIWA is not set up yet ...` del log o escriba el contenido del archivo en el campo **Setup code**. Si el archivo no existe, un intento de configuración crea uno nuevo y lo muestra en el log.
En un host al que nadie más puede acceder, puede desactivarlo con `TOKIWA_AUTH__SETUP_CODE_REQUIRED=false` ([Referencia de configuración](Configuration-es)).

**No queda ningún administrador (el log de arranque dice "no user has the admin role")**
Con la misma configuración que el servidor, ejecute `uv run tokiwa user create <nombre> --role admin` (en Docker: `docker compose ... exec tokiwa tokiwa user create ...`).

**El inicio de sesión dice "too many failed attempts" (429)**
Tras 5 fallos con el mismo usuario e IP de origen (`auth.login_max_failures`), o 30 desde la misma IP (`auth.login_max_failures_per_ip`), se rechazan los inicios de sesión, incluso con la contraseña correcta, hasta que los fallos antiguos salen de la ventana de 15 minutos (`auth.login_lockout_minutes`).
Espere o inicie sesión desde otro equipo (otra IP de origen). Los fallos y aciertos quedan en el registro de auditoría (**Settings → System**) como `auth.login.failure` / `auth.login.success` (con la IP de origen; nunca se registran contraseñas).

**Ha olvidado la contraseña del administrador**
Con la misma configuración que el servidor, ejecute `uv run tokiwa user reset-password <usuario>` y establezca una contraseña nueva (en Docker: `docker compose ... exec tokiwa tokiwa user reset-password <usuario>`).
Se cierran las sesiones existentes de ese usuario. Si los inicios de sesión se rechazan (429) tras varios fallos, el bloqueo se levanta en unos 15 minutos.

**La sesión se cerró al reiniciar**
Es posible que se haya perdido la clave de firma (`data/secret.key`). Compruebe que el directorio de datos sea persistente.

**Un ajuste que cambié no tiene efecto (se sigue usando el valor por defecto)**
Busque en el registro de arranque las líneas WARNING que empiezan por `config:` (nombran claves desconocidas, variables de entorno mal escritas y un archivo de configuración que no se encuentra).
`tokiwa config show --changed` muestra los valores efectivos y su origen (entorno / archivo de configuración / valor por defecto) ([Referencia de configuración](Configuration-es)).
Si monta `tokiwa.yaml` en Docker y aparece `config: ...: is a directory`, la ruta del archivo en el host es incorrecta.

## Sensores e ingesta

**Los eventos no llegan aunque el tráfico pasa por Gate**
1. Compruebe en el log de Gate si hay errores 401 / 403 en la ingesta (token incorrecto, ámbito insuficiente, token revocado).
   El token necesita los dos ámbitos, `ingest` y `gate`.
2. Compruebe que `--server` sea una URL desde la que se alcance el servidor de TOKIWA.
3. Si ejecuta `curl http://127.0.0.1:8080/__tokiwa/health` desde el host donde se ejecuta Gate, puede ver las estadísticas de envío
   (enviados, descartados, etc.).

**El token creado con `tokiwa token create` da "invalid token"**
Es posible que el comando y el servidor estén usando bases de datos distintas. La ruta por defecto de la base de datos (`./data/tokiwa.db`) es relativa,
así que ejecute el comando en el mismo directorio que el servidor (`backend/`) y con las mismas variables de entorno. Con Docker, use
`docker compose ... exec tokiwa tokiwa token create ...`.

**La ingesta recibe 403 "API token is not allowed from this address"**
El token tiene una restricción de origen (`--allowed-cidr`) y la dirección de cliente de la petición está fuera de ella. Detrás de un proxy inverso, el cliente que ve el servidor es el proxy: añada la dirección del proxy o haga que `FORWARDED_ALLOW_IPS` confíe en él para comprobar el cliente de `X-Forwarded-For`. La última dirección aceptada es `LAST_IP` en `tokiwa token list` (UI: **Ajustes → Tokens de API**).

**Alerta "Ingest token '…' started sending …" (`sensor.token_anomaly`)**
Un token de ingesta envió un volumen inusual, un dataset que nunca había enviado o un ID de sensor nuevo. Un token robado puede escribir eventos con cualquier IP de origen (y hacer bloquear una dirección inocente): revise el sensor que lo tiene y rótelo con `tokiwa token rotate` si no hay explicación. Un agente que envía lo acumulado justo tras reiniciarse también cuenta como "pico de volumen". Restringir el token con `--sensor-id` / `--dataset` / `--allowed-cidr` impide que esos eventos se acepten.

**Alerta «… has not been heard from for N min» (`system.sensor_silent`)**
Un token `ingest` / `gate` que se había usado antes lleva más de `selfmon.silence_minutes` (15 minutos por defecto) sin usarse. O bien se ha detenido el agente o el Gate que tiene ese token, o se ha cortado la ruta hacia el servidor, o se ha cambiado por otro token. El nombre del token está en el texto de la alerta, y la última dirección de origen en `details.last_used_ip` (y en `LAST_IP` de `tokiwa token list`). Si detuvo el sensor a propósito, revoque el token o póngalo en `selfmon.silence_exclude`. Falsas alarmas típicas: justo después de que el servidor estuviera caído mucho tiempo (no se comprueba nada hasta 3 minutos después del arranque), un token compartido por varios sensores (cuenta como «vivo» mientras funcione uno solo, así que la comprobación pasa por alto a los demás) y un agente antiguo que no puede enviar latidos (no actualizado a un TOKIWA que sí puede; en un sitio tranquilo con solo logs parece silencioso).

**Alerta «LLM budget at …» (`system.llm_budget`) o «Triage backlog …» (`system.triage_backlog`)**
El costo de las últimas 24 horas ha superado el 50 / 80 / 100 % de `llm.daily_budget_usd` (al 100 % se rechazan las llamadas al LLM y el triaje pasa a decisiones basadas en reglas; la detección no se detiene), o se acumulan alertas pendientes de evaluar. Compruebe el costo en la pantalla de LLM, `triage.min_severity_for_llm` y cualquier aumento brusco de alertas. `system.llm_audit_gap` indica que las filas de auditoría de las llamadas no se pudieron escribir en la BD (así que la cifra del presupuesto es menor que la real); revise `/api/v1/health/ready` y el espacio libre de la BD. Estas alertas se notifican sea cual sea la severidad mínima del canal de notificación (`notify.system_alerts_ignore_min_severity`, por defecto true). Los umbrales y demás están en `selfmon.*` ([Referencia de configuración](Configuration-es)).

**Alerta «Deception is off: …» (`system.deception_config`)**
El `deception.gate_derive_key` (o `deception.gate_derive_old_keys`) del servidor está definido pero no se puede usar (no es hexadecimal, tiene menos de 16 bytes). Hasta que se corrija, el Gate no recibe señuelos ni el canario de IA. Sustitúyalo por una clave creada con `tokiwa gate derive-key` o quite el ajuste ([Engaño](Deception-es)). Cuando funcione, la alerta se rearma en la siguiente comprobación (cada 60 segundos). Con `TOKIWA_STRICT_CONFIG=1` el servidor no arranca en este estado.

**Prometheus recibe 401 / 403 en `/api/v1/metrics`**
Hace falta un **token con el scope `metrics`** creado por un administrador (`tokiwa token create prometheus --scope metrics`, o **Ajustes → Tokens de API** en la UI). Un JWT de inicio de sesión o un token con scope `ingest` / `read` no puede leerlo (401 / 403). `metrics_path` es `/api/v1/metrics`, y el token se pasa como `Authorization: Bearer`.

**Todos los accesos parecen venir de la misma IP (la del balanceador de carga)**
Si Gate está detrás de un balanceador de carga, configure `--trust-forwarded-for` (`TOKIWA_GATE__TRUST_FORWARDED_FOR=true`). Enumere las direcciones del LB en `gate.trusted_proxies` (`TOKIWA_GATE__TRUSTED_PROXIES='["10.0.0.0/8"]'`). Si no, un cliente que llegue directamente a Gate también puede declarar una IP de origen.
Úselo **solo detrás de un balanceador de carga de confianza**. En otros entornos, permitiría suplantar la IP de origen.

**WebSocket ha dejado de funcionar**
Gate v0.1 no admite WebSocket (devuelve 501). Enrute las rutas de WebSocket sin pasar por Gate.

**Ninguna regla Sigma genera alertas**
Busque en el registro de arranque un ERROR `sigma rule dir ... not found` o `sigma: no valid rule file`. Con la sesión iniciada, la interfaz llama a `/api/v1/health` cada 30 segundos: mire esa respuesta en las herramientas de desarrollo del navegador (pestaña Red); con curl, envíe el `access_token` de `/api/v1/auth/login` como `Authorization: Bearer`. Si `checks.sigma.status` es `degraded`, falta el directorio de reglas o no se pudo leer ninguna regla válida (los administradores ven además las rutas probadas). Configure `detection.sigma_rule_dirs` (`TOKIWA_DETECTION__SIGMA_RULE_DIRS`) con una ruta absoluta. Sin iniciar sesión, `/health` siempre devuelve `{"status": "ok"}`, para no mostrar el estado interno a monitores ni a atacantes.

## Acciones de respuesta

**Se aprobó, pero no se bloquea**
- El intervalo con el que Gate obtiene la política es de 5 segundos por defecto. Espere un poco y vuelva a comprobarlo.
- Compruebe que el estado de la acción de respuesta no sea `failed`. Si se solapa con los objetivos protegidos (`response.protected_cidrs`) o con las IP del propio servidor,
  falla en la revalidación que se hace justo antes de la ejecución.
- Compruebe que la IP bloqueada coincida con la IP de origen que ve Gate (si está detrás de un balanceador de carga, consulte el punto anterior).

**Algo se detecta pero no se propone ninguna respuesta**
Cuando todos los eventos de evidencia son de baja confianza (`ingest.trust=low`: `gate.*` / `deception.*` desde un token sin el ámbito gate), no se crean propuestas de reglas, LLM ni políticas (auditoría #40: un token de ingesta normal puede escribir cualquier IP de origen). El registro de auditoría guarda `response.propose_dropped_low_trust`. Dé al Gate un token con `--scope ingest --scope gate`. Una persona puede proponer la acción, pero nunca se aprueba automáticamente.

**Las notificaciones de solicitud de aprobación no llegan a Slack u otro servicio**
Aunque el canal devuelva 429, un timeout o 5xx, las solicitudes de aprobación se conservan en la cola de salida y se reenvían (hasta `notify.outbox_give_up_hours` = 24 horas). Un administrador puede consultar con la API `GET /api/v1/notify/outbox` las notificaciones en reenvío (`pending`) y las abandonadas (`failed`), con su canal y su último error. Si el `last_error` de una `failed` es `HTTP 404` / `HTTP 401`, corrija la URL o el token del canal (reenviar no lo arregla). `destination refused` significa que se topó con las restricciones de destino (`notify.allowed_hosts` / `notify.block_private_destinations`). Las propuestas pendientes de aprobación aparecen en la página «Response» (Respuesta) de la UI aunque la notificación no llegue. Las solicitudes de aprobación de la misma campaña se combinan en un solo mensaje durante `notify.proposal_group_seconds`.

**Hay demasiadas acciones de respuesta pendientes de aprobación**
Las propuestas del mismo tipo y para el mismo objetivo se agrupan en una sola, pero se crea una por cada origen. Suba la severidad mínima que se envía al LLM
(`triage.min_severity_for_llm`) o rechace las propuestas claramente innecesarias. Los detectores con muchos falsos positivos pueden desactivarse en
**Rules → Detectors** (Reglas de detección → Detectores).

## LLM

**No se usa el LLM (las respuestas son simuladas)**
Compruebe el proveedor y su disponibilidad en **Current status** (Estado actual) de **LLM → Settings** (LLM → Configuración). Con `auto`, si no hay clave de API de Anthropic, se usa `mock`.
Compruebe si definió `ANTHROPIC_API_KEY` antes de arrancar el servidor o si introdujo la clave en la interfaz, y ejecute **Connection test** (Prueba de conexión).
Si «Current status» (Estado actual) indica que funciona con mock, o el resultado de la prueba muestra `mock`, latencia de 0–1 ms y coste $0, el proveedor está configurado como `mock`. Cámbielo a `auto` o `Anthropic` y guarde.

**El copiloto falla con «400 … too many optional parameters»**
Anthropic rechaza las definiciones de herramientas strict (máximo 24 parámetros opcionales por solicitud). Las versiones actuales envían las herramientas sin strict automáticamente si se superaría el límite (las entradas de las herramientas se siguen validando en el servidor). Actualice si usa una versión anterior.

**El triaje con LLM se detuvo a mitad de camino**
Es posible que se haya agotado el presupuesto diario (`llm.daily_budget_usd`, $5 por defecto). Ese día se pasa a la evaluación basada en reglas.
Compruébelo en **LLM → Usage** (LLM → Uso).

**El LLM rechazó responder (refusal)**
Los rechazos debidos a las funciones de seguridad del modelo se tratan como un comportamiento normal. Para esa alerta se recurre a la evaluación basada en reglas.
Puede comprobar el estado en **LLM → Call log** (LLM → Registro de llamadas).

## Inteligencia de vulnerabilidades

**La sincronización falla**
Se necesitan conexiones salientes desde el entorno donde se ejecuta TOKIWA hacia cada servicio (NVD, CISA, FIRST, OSV, JVN, GitHub, etc.).
Sin clave de API, NVD impone límites más estrictos a la velocidad de obtención, y GitHub también es más estable con un token.
Es posible que JVN no pueda obtenerse debido a la renovación del servicio por parte del proveedor (aún no verificado).

## Docker

**`PermissionError: /data/...` o "/data is not writable"**
El contenedor se ejecuta con uid 10001. Si usa un bind mount, cambie el propietario del directorio del host con
`sudo chown -R 10001:10001 <dir>` (con un volumen con nombre, los permisos quedan bien de forma automática).

**El contenedor queda en estado `unhealthy`**
Compruebe la causa con `docker inspect --format '{{json .State.Health}}' <container>`. En los roles sin HTTP (agent / sim),
defina `TOKIWA_HEALTHCHECK_URL=none`; en Gate, `http://127.0.0.1:8080/__tokiwa/health`.

**Las actualizaciones en tiempo real se detienen detrás de un proxy inverso**
Desactive el búfer para SSE (`/api/v1/stream`) y alargue el tiempo de espera de lectura (consulte el ejemplo de nginx en [Instalación y operación](Installation-es)).

## Datos

**Restablecer todo (empezar desde cero)**
⚠️ Se eliminan todos los eventos, alertas, usuarios, tokens de API y la clave de firma. Después hay que crear y configurar tokens nuevos para los sensores.

```bash
# Desde el código fuente: detenga antes el servidor
rm -rf backend/data            # o la ubicación de TOKIWA_SERVER__DATA_DIR / TOKIWA_DATABASE__URL si las cambió

# Docker Compose (deploy/compose.yaml): -v también elimina los volúmenes (tokiwa-data, postgres-data)
docker compose -f deploy/compose.yaml down -v && make up

# Laboratorio (lab/compose.yaml): también se vuelven a crear los tokens del laboratorio
docker compose -f lab/compose.yaml down -v && docker compose -f lab/compose.yaml up --build -d
```

Con un PostgreSQL externo, elimine y vuelva a crear la base de datos. Tras reiniciar, la interfaz abre la pantalla de configuración inicial.
Los datos de inicio de sesión antiguos que queden en el navegador dejan de ser válidos porque cambia la clave de firma (borre los datos del sitio si lo prefiere).

**Han desaparecido datos antiguos / me preocupa que vayan a desaparecer**
Los datos que superan su período de retención (`retention.*`) se borran automáticamente por defecto. Durante 60 minutos tras el arranque (`retention.initial_delay_minutes`) no se borra nada, y el número de filas previstas para borrar se escribe en el log de arranque como WARNING. Para comprobarlo antes, use `tokiwa retention run --dry-run`; para detenerlo, `retention.enabled=false`; para conservar más tiempo, aumente `retention.events_days` y similares (0 = sin límite). No se borran las evidencias como las de los incidentes abiertos ni el registro de auditoría. Para más detalles, vea «13. Dimensionamiento y retención» en la [guía de despliegue y operación](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md).

**El disco está casi lleno / la BD es grande**
Compruebe el espacio libre con `GET /api/v1/health/ready` (requiere inicio de sesión) y `tokiwa retention status`. Cuando el espacio libre baja del 5 %, los eventos nuevos se guardan sin el cuerpo en bruto ni las cabeceras (etiqueta `storage_degraded`), y por debajo del 10 % la purga pasa a la retención más corta. SQLite no reduce su archivo al borrar, así que ejecute `tokiwa retention vacuum --yes` cuando pueda detenerlo. Con PostgreSQL, configure `retention.max_db_mb` y devuelva el espacio con `VACUUM FULL` / `pg_repack`.

**El log de Gate / del agente muestra HTTP 503 o 429 (`Retry-After`)**
El 503 aparece cuando no se puede escribir en la BD (disco lleno, espera de un bloqueo, conexión caída), y el 429 cuando se ha configurado `server.ingest_events_per_second` / `ingest_bytes_per_second` y se ha superado. El emisor conserva los eventos, espera el tiempo de `Retry-After` (hasta 300 segundos) y reenvía. Si el 503 continúa, revise «El disco está casi lleno» más arriba.

**Aparecen errores después de actualizar**
v0.1 no tiene migración automática del esquema. Revise los cambios de esquema en las notas de la versión o en `HANDOFF.md` y,
si es necesario, restaure desde una copia de seguridad.


## El arranque se detiene con "the database schema is at revision …"

La revisión del esquema de la base de datos no coincide con este TOKIWA (auditoría #162). El mensaje indica el caso:

- **`this TOKIWA needs …`** (la base de datos es más antigua): haga una copia de seguridad, ejecute `tokiwa db upgrade` y arranque (con Docker: `docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade`). Para migrar al arrancar, ponga `TOKIWA_DATABASE__AUTO_UPGRADE=true`.
- **`which this TOKIWA does not know`** (la base de datos es más nueva): un TOKIWA anterior abre una base migrada por uno más nuevo. Ejecute la versión nueva o restaure la copia hecha antes de la migración (no hay downgrade).
- **`missing parts of the schema`**: faltan tablas, columnas o índices: una base editada a mano o un fallo de migración. Restaure una copia y notifíquelo en un Issue.

`tokiwa db status` (no cambia nada) muestra la revisión actual y las migraciones pendientes.

## El arranque se detiene con "database ... has no users"

TOKIWA no arranca si está instalado (existe `<data_dir>/installed`) pero la base de datos está vacía (auditoría #160). Causas típicas: un `tokiwa.db`
restaurado sin su archivo `-wal`, un `TOKIWA_DATABASE__URL` mal escrito o una ruta relativa resuelta desde otro directorio de trabajo. Compruebe las rutas
resueltas `data_dir=` y `database=` en el registro de arranque y apunte a la base de datos correcta. Use `TOKIWA_ALLOW_EMPTY_DB=1` solo para empezar vacío a propósito.

---

Si el problema persiste, abra un [Issue](https://github.com/JUCK-Kurohasu/TOKIWA/issues) indicando los comandos ejecutados, los logs (**ocultando la información secreta**) y el entorno.
