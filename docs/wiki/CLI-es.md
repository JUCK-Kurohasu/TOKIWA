> 🌐 [日本語](CLI) · [English](CLI-en) · [中文](CLI-zh) · **Español**

# Referencia de la CLI

Todas las operaciones se realizan con el comando `tokiwa`. Si se usa desde el código fuente, `uv run tokiwa ...` en el directorio `backend/`;
en la imagen Docker, `tokiwa ...` (o el nombre del subcomando como argumento del contenedor).
Las opciones actualizadas de cada comando pueden consultarse con `--help`.

| Comando | Descripción |
|---|---|
| `tokiwa version` | Muestra la versión |
| `tokiwa serve` | Servidor (API, interfaz, ingesta, trabajos en segundo plano) |
| `tokiwa user` | Gestión de usuarios |
| `tokiwa token` | Tokens de API para sensores |
| `tokiwa gate` | Sensor de tipo proxy inverso |
| `tokiwa agent` | Sensor de host y reenvío de logs |
| `tokiwa intel` | Feeds de vulnerabilidades |
| `tokiwa sim` | Simulador de tráfico para el laboratorio |
| `tokiwa eval` | Arnés de evaluación |
| `tokiwa data` | Borrar / exportar los datos de una IP o sesión |
| `tokiwa backup` | Copia de seguridad, verificación y restauración de la BD SQLite y los archivos de claves |

> ⚠️ Ejecute los comandos que acceden directamente a la base de datos (`user`, `token`, `intel`, etc.) con **la misma configuración** que el servidor (el mismo directorio actual
> o el mismo `TOKIWA_DATABASE__URL`). La ruta por defecto de la base de datos, `./data/tokiwa.db`, es relativa.

## tokiwa serve

```bash
tokiwa serve [--host HOST] [--port 8788] [--reload] [--no-jobs]
```

| Opción | Descripción |
|---|---|
| `--host` / `--port` | Escucha (por defecto, el valor de la configuración; puerto 8788) |
| `--reload` | Reinicio automático al cambiar el código (para desarrollo) |
| `--no-jobs` | No inicia los trabajos periódicos (sincronización de inteligencia, procesamiento de vencimientos, etc.) |

La documentación de la API está en `http://<server>:8788/api/docs` y la comprobación de estado, en `/api/v1/health`.
La documentación de la API (`/api/docs`, `/api/openapi.json`) es pública sin autenticación. Con `TOKIWA_ENV=prod` (el valor
por defecto de la imagen Docker) está desactivada por defecto; en los demás casos (por ejemplo, el `dev` por defecto de
`uv run tokiwa serve`) está activada. Si se escribe `true` / `false` en `server.expose_docs` (variable de entorno
`TOKIWA_SERVER__EXPOSE_DOCS`), ese valor tiene prioridad. La
comprobación de estado no requiere autenticación, pero solo devuelve la versión a un usuario con sesión iniciada.

## tokiwa user create

```bash
tokiwa user create <username> [--role admin|analyst|viewer]
```

La contraseña se solicita de forma interactiva (dos veces, con la entrada oculta). El rol por defecto es `analyst`.
Si ya existe un usuario con ese nombre, el comando muestra un error y termina con código 1. La creación queda en el registro de auditoría como `user.create` (actor `cli`).
También sirve para recuperar el acceso cuando no queda ningún administrador (`--role admin`).

## tokiwa user reset-password

```bash
tokiwa user reset-password <username>
```

Pide una contraseña nueva (dos veces, con la entrada oculta) y la establece. Se cierran todas las sesiones existentes de ese usuario y el registro de auditoría guarda `user.password_reset` (actor `cli`; nunca se registra la contraseña). Úselo si se pierde la contraseña del administrador.

## tokiwa token create

```bash
tokiwa token create <name> [--scope ingest] [--scope gate] [--sensor-id ID ...] [--dataset PATTERN ...] \
                    [--allowed-cidr CIDR ...] [--expires-in-days N]
```

El ámbito por defecto es **solo** `ingest`. Para un token de Gate indique `--scope ingest --scope gate` explícitamente (el ámbito `gate` puede leer la política de Gate, con rutas señuelo, valores canario y la lista de bloqueo, así que délo solo a los Gate). El token (`tkw_...`) se muestra **una sola vez**.
`--sensor-id` / `--dataset` (repetibles) vinculan el token a IDs de sensor y datasets ([Conexión de sensores](Sensors-es)).
`--expires-in-days N` fija una caducidad (por defecto: nunca). Un token caducado recibe 401.
`--allowed-cidr` (repetible; `10.0.4.0/24`, `192.0.2.7`...) limita las direcciones de cliente desde las que se puede usar el token; las peticiones desde otras reciben 403. El cliente es el par que ve el servidor (el proxy, detrás de un proxy inverso); solo es el cliente de `X-Forwarded-For` cuando `FORWARDED_ALLOW_IPS` confía en ese proxy.

## tokiwa token list / revoke / rotate

```bash
tokiwa token list [--all]                                  # lista (nunca muestra secretos; --all incluye revocados)
tokiwa token revoke <id|name>                              # revocar ahora
tokiwa token rotate <id|name> [--grace-hours 24] [--expires-in-days N]   # emite un token nuevo (una sola vez en stdout)
```

`list` muestra también la última dirección de cliente aceptada (`LAST_IP`) y la restricción de origen (`SOURCES`, `any` si no hay).

Funcionan en el host del servidor sin iniciar sesión como administrador (contraseña perdida, incidente en curso). Cada
operación queda en el registro de auditoría con el actor `cli`. `rotate` emite un token nuevo con el mismo nombre, ámbitos
y vinculación y mantiene válido el anterior durante `--grace-hours` (24 horas por defecto; 0 lo revoca ya). Gate vuelve a
leer su archivo de token cuando cambia, así que basta con escribir el token nuevo en el archivo, sin reiniciar. Si un nombre
coincide con varios tokens activos, indique el id.

## tokiwa config show

```bash
tokiwa config show [--changed] [-s SECTION] [--db] [--json] [--check]
```

Muestra los ajustes efectivos con su origen (los secretos como `<set>`). Detalles: [Referencia de configuración](Configuration-es).

```bash
tokiwa config check-env .env          # erratas en .env y variables que Compose no pasa al servidor (código 1 si hay alguna)
tokiwa config server-env [--write]    # las variables que deploy/compose.yaml pasa al servidor (--write actualiza el archivo)
```

`deploy/compose.yaml` no pasa todo `.env` al servidor, solo las variables que lee. Un nombre fuera de esa lista nunca llega al servidor ni aparece en sus avisos de arranque, así que ejecute `check-env` tras editar `.env` ([Instalación](Installation-es)).

## tokiwa db status / upgrade

```bash
tokiwa db status [--json]      # revisión del esquema de la base de datos y migraciones pendientes (no cambia nada)
tokiwa db upgrade              # ejecuta las migraciones pendientes (haga antes una copia de seguridad)
```

La base de datos lleva una revisión del esquema y el servidor no arranca con una antigua (copia de seguridad y luego `db upgrade`). Una base de datos anterior al versionado del esquema se actualiza automáticamente al arrancar. Una base migrada por un TOKIWA más nuevo siempre se rechaza (no hay downgrade). `status` sale con 0 (al día / vacía), 1 (pendiente / sin versionar) o 2 (demasiado nueva / partes ausentes). `tokiwa db revision -m "..."` es para desarrolladores (crea un script de migración).

## tokiwa backup create / verify / restore

`tokiwa backup create --out DIR [--keys-only]` crea en `DIR/tokiwa-backup-<hora UTC>/` la BD SQLite (con la API de copia en línea, así que es consistente incluso en ejecución; un único archivo sin `-wal`/`-shm`), `secret.key`, `deception.key`, `gate-policy-signing.key`, `gate-policy-signing-mldsa65.key` (firma híbrida, #244) y `llm.key` y `audit-subject.key` (#236: la clave de los hashes de sujeto del registro de auditoría de `tokiwa data purge|export`; existe tras la primera purga / exportación) si existen, y `manifest.json` (hora de creación, versión, revisión del esquema, número de usuarios y el SHA-256 de cada archivo). Tras crearla comprueba `PRAGMA integrity_check` y que el número de usuarios sea > 0; si falla, no deja ninguna copia. `tokiwa backup verify BACKUP_DIR` solo comprueba los hashes del manifiesto, `integrity_check` y el número de usuarios, y no cambia nada. `tokiwa backup restore BACKUP_DIR [--force] [--keys-only]` verifica primero y luego restaura.

- **Los secretos van en texto plano** (la BD contiene la clave de firma JWT, el anillo de claves de Deception, la clave de firma de políticas de Gate y los hashes de contraseñas y tokens de API). Los archivos se crean con permisos 600 y los directorios con 700, y la CLI no muestra su contenido, pero TOKIWA no los cifra. Cifre la copia antes de sacarla del host. Los hashes del manifiesto sirven para detectar accidentes (como una copia truncada), no para detectar manipulación.
- Restaure **solo tras detener el servidor**. Sin `--force` se rechaza (código de salida 2) si la BD de destino tiene usuarios o si hay `-shm`/`-wal` a su lado (en ejecución o tras una caída). Incluso con `--force`, la BD y las claves que se reemplazan se conservan como `*.before-restore-<hora>`. Los archivos de claves se dejan con permisos 600. Si la BD restaurada es de una revisión antigua, ejecute `tokiwa db status` / `db upgrade`.
- En una configuración con PostgreSQL no se toma la BD, y `create` se rechaza salvo que se indique `--keys-only` (para no confundir una copia solo de claves con una completa). Para la BD use `pg_dump` / `pg_restore` (`docs/deploy.md` §7). Restaurar una copia SQLite en una configuración PostgreSQL también se rechaza (`--keys-only` restaura solo las claves).
- Códigos de salida: 0 éxito / 1 error (por ejemplo, fallo de verificación) / 2 rechazo (hace falta `--force`, PostgreSQL, o se sospecha que el servidor está en ejecución).

## tokiwa data purge / export / audit-lookup

```bash
tokiwa data purge  [--ip IP | --cidr 203.0.113.0/24] [--session ID] [--before 2026-11-01] [--yes]   # por defecto solo cuenta (dry run)
tokiwa data export [--ip IP | --cidr CIDR] [--session ID] [--before ...] [--out subject.jsonl]
tokiwa data audit-lookup --ip IP | --cidr CIDR | --session ID     # ¿se purgó / exportó antes este sujeto?
```

Borra o exporta todo lo guardado sobre una IP de origen (o una red con `--cidr`), una sesión de actor o un intervalo de tiempo (solicitudes de acceso o supresión de interesados, datos de clientes ingeridos por error). Los criterios se combinan con AND (`--ip` y `--cidr` son alternativos). Cobertura (ampliada en #236):

- `events`, `actor_sessions`, `deception_trips`: se borran las filas.
- `alerts`: la fila se mantiene (los incidentes la referencian). Si la IP de origen es el sujeto, `source_ip` pasa a NULL y se vacía `details`. Las entradas de `entities` que coinciden se eliminan; el sujeto dentro del título, la descripción, el veredicto del LLM (triage) y las etiquetas se sustituye por `[purged]`.
- `incidents`: se eliminan las entradas coincidentes de `source_ips`; el sujeto dentro del título, el resumen, el análisis del LLM y las etiquetas se sustituye por `[purged]` (la fila se mantiene).
- Conversaciones y mensajes del copiloto: el sujeto dentro del texto del mensaje, los resultados de herramientas (`blocks`) y el título de la conversación se sustituye por `[purged]`.
- Registro de accesos (`access_log`): se sustituye el sujeto dentro de `filters` (valores escritos en un filtro) y `target`. El registro no guarda la dirección del cliente de quien consulta (solo el nombre de usuario), así que no hay nada más del sujeto en él.
- `llm_calls`: solo se vacían el prompt y la respuesta (se conserva el coste). Los textos también caducan solos tras `retention.llm_calls_body_days` (7 por defecto); el punto «retención corta de los textos» de #236 ya estaba implementado.

El texto libre se compara analizando con `ipaddress` cada token con aspecto de IP: las grafías IPv6 mapeada desde IPv4 y expandida son la misma dirección, y `10.0.0.1` no coincide con `10.0.0.10` (también se trata un puerto como en `1.2.3.4:8080`). Un ID de sesión es una coincidencia exacta de token completo. **No se encuentra**: una IP escrita en otra notación (hexadecimal, entero, octal, codificada en URL), el ID de zona IPv6 (el `%eth0` de `fe80::1%eth0` permanece), nada dentro de base64 o datos comprimidos. Una ejecución solo con `--before` no tiene sujeto que buscar, así que estas tablas de texto no se tocan (las limpia la retención). El dry run muestra recuentos por tabla y por campo y no cambia nada. `export` lista las mismas filas (en las tablas de texto solo los campos que contienen el sujeto) como JSONL (un `{"table": ..., "row": {...}}` por línea); el archivo de `--out` tiene permisos 600.

**El registro de auditoría no guarda el sujeto en claro** (#236). Las entradas `data.purge` / `data.export` (incluido el dry run; actor `cli`) solo contienen el tipo de sujeto, los primeros 32 dígitos hexadecimales de `HMAC-SHA256(clave, "<tipo>:<valor canónico>")` y los recuentos. La clave es `audit-subject.key` en el directorio de datos (se crea con permisos 600 en el primer uso; es independiente de `secret.key`, así que rotar la clave JWT no le afecta; está incluida en `tokiwa backup`). `tokiwa data audit-lookup` calcula el mismo hash y lista las ejecuciones que coinciden (hora, acción, recuentos). Un CIDR se calcula como la cadena exacta, así que una ejecución con `--cidr` no se encuentra con `--ip`. Sin la clave (perdida, no restaurada desde una copia) las entradas ya no se pueden comparar. Las entradas escritas en claro antes de #236 no se reescriben (el registro de auditoría es un registro de integridad); hágalas caducar con `retention.audit_days`. La ruta de `--out` tampoco se registra.

**No cubierto**: eventos donde el sujeto aparece solo como destino (`dest_ip`) o en el cuerpo de otro evento, `response_actions` (el registro de bloqueos y de quién los aprobó), notificaciones en cola (`notify_outbox`), el registro de auditoría y las copias de seguridad. La seudonimización de IPs al mostrarlas no está implementada (se decidirá en el ADR de política P10).

## tokiwa retention run / status / vacuum

Sirve para comprobar y ejecutar manualmente el borrado automático por período de retención (`retention.*` en la [referencia de configuración](Configuration-es)). `tokiwa retention run --dry-run` solo muestra cuántos registros se borrarían y no cambia nada (`--pressure` muestra también el resultado con la retención más corta que se usa cuando queda poco espacio en disco). Sin `--dry-run` borra ahora mismo, sin la espera posterior al arranque (no se borran los incidentes abiertos, las respuestas propuestas o activas, las evidencias de los disparos de Deception ni el registro de auditoría; queda registrado en el registro de auditoría con el actor `retention`). `tokiwa retention status` muestra el espacio libre y el resultado de la última ejecución; `tokiwa retention vacuum --yes` devuelve al SO el espacio de SQLite (necesita un espacio libre del tamaño de la BD y bloquea las escrituras mientras se ejecuta; sin `--yes` solo comprueba). El primer borrado del trabajo periódico se retrasa para que no ocurra justo después de una actualización.

## tokiwa gate policy-key

Muestra la **clave pública** de firma de políticas del servidor (el valor que se fija en un Gate; ejecútelo en el host / contenedor del servidor; crea la clave si no existe). `--json` imprime JSON.

```bash
tokiwa gate policy-key [--json] [--mldsa]
```

Con `--mldsa` crea además la clave ML-DSA-65 de la firma híbrida (`gate-policy-signing-mldsa65.key`, permisos 600) y muestra `mldsa65:<huella>` (sin él, una clave existente se muestra y una inexistente no se crea).
Fije las dos en un Gate: `ed25519:<clave>,mldsa65:<huella>`. Donde ML-DSA no esté disponible termina con error (la clave Ed25519 se muestra antes). `tokiwa backup` también incluye la clave ML-DSA. Véase [Sensores](Sensors-es).

## tokiwa gate derive-key

`tokiwa gate derive-key` muestra una clave aleatoria nueva (64 dígitos hexadecimales) para `deception.gate_derive_key`. Con `--fingerprint` muestra la huella de la clave configurada en ese proceso (los primeros 8 dígitos de un HMAC de la clave; la clave en sí no se muestra), de modo que se pueden comparar el servidor y cada Gate (si difieren, el Gate no sirve señuelos; [Engaño](Deception-es)).

El mismo comando sirve para crear la clave de `gate.credential_ref_key` (distinguir por su credencial a los usuarios que comparten una IP). Use **claves distintas** para las dos opciones (el Gate rechaza el mismo valor) y dé esta última solo a los Gate. `--fingerprint` solo consulta `deception.gate_derive_key`; la huella de `gate.credential_ref_key` aparece en `/__tokiwa/health` de cada Gate.

## tokiwa gate spool status / purge

Sirve para comprobar y borrar el volcado a disco de Gate (donde esperan los eventos mientras el servidor no responde; **texto plano**, eventos ya enmascarados). Ejecútelo con el mismo usuario que Gate
(con Docker: `docker compose --profile gate exec gate tokiwa gate spool status`).

```bash
tokiwa gate spool status [--sensor-id ID] [--spool-dir DIR] [--json]
tokiwa gate spool purge  [--scope others|own|all] [--sensor-id ID] [--spool-dir DIR] [--yes]
```

- `status` es de solo lectura y muestra el número de segmentos, los eventos pendientes (líneas), los bytes, la marca de tiempo más antigua, los permisos, el propietario, el espacio libre y los demás directorios `gate-spool-*` del mismo lugar (otros `sensor_id`, restos de ejecuciones anteriores). **Nunca imprime el contenido de los eventos**.
- `purge` **no borra nada hasta que añada `--yes`**; solo lista lo que se borraría (simulacro). Con `--scope others` (por defecto) solo los restos, `own` el volcado de este Gate (detenga antes Gate), `all` ambos.
  Solo se borran archivos llamados `spool-<10 dígitos>.jsonl`; si hay otros archivos, el directorio se conserva. Los eventos borrados nunca llegaron al servidor, así que no se pueden recuperar.
- Ubicación, permisos y baja del servicio: `docs/gate.md`, sección 4 (el cifrado en reposo no está implementado).

## tokiwa gate run

```bash
tokiwa gate run --upstream http://127.0.0.1:3000 [--listen 0.0.0.0:8080] [--server http://127.0.0.1:8788] \
  [--token-file PATH] [--trust-forwarded-for] ...
```

| Opción | Por defecto | Descripción |
|---|---|---|
| `--upstream` | Valor de la configuración | URL de destino del reenvío |
| `--listen` | `0.0.0.0:8080` | `host:port` de escucha |
| `--server` | Valor de la configuración | URL del servidor de TOKIWA |
| `--token` / `--token-file` | — | Token de API (se recomienda la variable de entorno `TOKIWA_GATE__INGEST_TOKEN` o un archivo; el archivo se relee cuando cambia y tras un 401) |
| `--sensor-id` | `gate-1` | ID del sensor que se registra en los eventos |
| `--capture-body-bytes` | 4096 | Número de bytes iniciales del cuerpo que se capturan |
| `--trust-forwarded-for` | off | Obtiene el origen de `X-Forwarded-For` (solo detrás de un balanceador de carga de confianza; enumere sus direcciones en `gate.trusted_proxies`) |
| `--policy-refresh` | 5 | Intervalo de obtención de la política (segundos) |
| `--batch-size` / `--flush-interval` | 100 / 1.0 | Lotes de envío |
| `--upstream-timeout` | 30 | Tiempo de espera de lectura/escritura con el upstream (segundos) |
| `--max-queue` | 10000 | Límite de eventos pendientes de envío en memoria. Al superar la mitad se pasan a disco; al superar el límite se descartan primero los más antiguos |
| `--spool-max-mb` / `--spool-dir` | 256 / `<data_dir>/gate-spool-<sensor-id>` | Límite (MiB; 0 = solo memoria) y ubicación del volcado a disco de los eventos pendientes de envío |
| `--inflight-report-seconds` | 15 | Segundos tras los cuales una solicitud cuya respuesta no termina se notifica una sola vez, antes de que acabe (0 lo desactiva) |
| `--preserve-host` / `--rewrite-host` | preserve | Si el encabezado Host se envía tal cual o se reescribe con el del upstream |
| `--access-log` | off | Log de acceso de uvicorn |
| `--log-level` | Valor de la configuración | Nivel de log |

## tokiwa agent

```bash
tokiwa agent run  [--server-url URL] [--nginx PATH ...] [--caddy PATH ...] [--suricata PATH ...] [--zeek-dir PATH ...]
tokiwa agent once [--print] [--max-events 1000] ...
```

| Opción | Descripción |
|---|---|
| `--server-url` | URL del servidor de TOKIWA |
| `--token` | Token de API (se recomienda la variable de entorno `TOKIWA_AGENT__INGEST_TOKEN`) |
| `--sensor-id` | ID del sensor (por defecto, el nombre del host) |
| `--interval` | Intervalo del sensor de host (segundos) |
| `--host-sensor / --no-host-sensor` | Recopilación de puertos en escucha y conexiones |
| `--connections / --no-connections` | Notificación de nuevas conexiones TCP |
| `--nginx` / `--caddy` / `--suricata` / `--zeek-dir` | Logs que se ingieren (pueden indicarse varios) |
| `--from-beginning / --from-end` | Desde dónde se leen los logs (por defecto: desde el final) |
| `once --print` | Recopila una sola vez y muestra el JSON sin enviarlo (para comprobar el funcionamiento) |

## tokiwa intel

```bash
tokiwa intel sync [-s kev] [-s nvd]   # Ejecuta una sincronización (por defecto: todas las fuentes habilitadas)
tokiwa intel status                   # Estado de sincronización por fuente
tokiwa intel show CVE-2021-44228 [--json]   # Muestra un elemento integrado (ID de CVE / GHSA / JVNDB)
```

## tokiwa sim

```bash
tokiwa sim profiles
tokiwa sim run      [--profile mixed] [--target http://localhost:8080] [--sessions N] [--seed 1] \
                    [--time-scale 1.0] [--spread 60] [--max-requests 2000] [--max-rps 50] \
                    [--spoof-xff] [--record FILE.jsonl] [--loop] [--i-own-this-target]
tokiwa sim generate --out FILE.jsonl [--profile mixed] [--sessions N] [--seed 1] [--start ISO8601] [--spread 1800] [--no-canary] \
                    [--benign-ratio 0.9] [--credential-refs]
tokiwa sim ingest   [--server http://localhost:8788] [--token-file PATH] [--profile mixed] [--batch-size 200]
```

| Subcomando | Descripción |
|---|---|
| `profiles` | Lista de perfiles |
| `run` | Envía tráfico real al objetivo del laboratorio (Gate) |
| `generate` | Genera un dataset etiquetado sin usar la red (con el mismo seed, el mismo archivo) |
| `ingest` | Envía eventos sintéticos directamente a la API de ingesta (no requiere Gate) |

`--profile` se indica como `ai_agent`, `ai_agent,scanner`, `ai_agent=2,benign_browser=5`, `mixed` o `ci` (el conjunto de evaluación de la CI: 30 sesiones por perfil de IA reservado (holdout)).
Con `--time-scale` inferior a 1 termina antes, pero cambia el ritmo de las solicitudes, lo que también afecta a las características usadas en la clasificación de IA.
`--benign-ratio r` (`generate`) deja las sesiones de ataque tal cual y añade sesiones benignas hasta que las benignas sean la proporción `r` del total (un valor entre 0 y 1; `0.99` significa 99 % benignas, de modo que 10 sesiones de ataque van con 990 benignas). Las sesiones benignas añadidas provienen de direcciones distintas de `100.64.0.0/10`.
`--credential-refs` (`generate`) añade el label con la referencia a la credencial, como un Gate con `gate.credential_ref_key`. Reproduzca dos conjuntos con el mismo `seed`, con y sin la opción, para comparar el efecto de distinguir a los usuarios que comparten una IP.

## tokiwa eval

```bash
tokiwa eval run --dataset FILE.jsonl [--llm mock|live] [--budget-usd N] [--out DIR] \
                [--compare PREV] [--fail-on-regression] [--allow-mismatch] [--speed 0] [--json]
tokiwa eval compare <current> <previous> [--fail-on-regression] [--allow-mismatch]
tokiwa eval import-artex <source> --out FILE.jsonl [--host HOST] [--session LABEL] [--source-ip IP] \
                         [--since T] [--until T] [--split-gap-minutes N]
tokiwa eval info FILE.jsonl
tokiwa eval sweep --param KNOB [--value V ...] | --all  [--set KNOB=V ...] [--sessions 30] [--seed 7] [--out DIR]
tokiwa eval check-tolerances RUN_DIR [--print-measured]
tokiwa eval multiseed [--profile ci] [--seeds 7,8,9|7-11] [--benign-ratio R] [--jobs N] [--out DIR]
tokiwa eval sweep-ratio [--ratio R ...] [--attack-mix name=count,...] [--seed 7] [--out DIR]
tokiwa eval ablate --dataset FILE.jsonl [--variant NAME ...] [--list] [--jobs N] [--out DIR]
```

| Opción | Descripción |
|---|---|
| `--llm` | `mock` (gratis, sin conexión; por defecto) o `live` (el proveedor configurado; **genera costos**) |
| `--budget-usd` | **Obligatorio** con `--llm live`. Límite de costo de esta ejecución |
| `--max-sessions` | Límite superior del número de sesiones que se reproducen (se reduce de forma estratificada por perfil; 0 = sin límite). Por defecto: sin límite con mock, 60 con `--llm live` |
| `multiseed` | Ejecuta la misma mezcla con varios seeds y escribe en `seeds.md` la media ± DE (desviación estándar muestral) de las métricas principales, más x / n agrupados con su intervalo del 95 % (con el número de seeds) |
| `sweep-ratio` | Mantiene fijas las sesiones de ataque y sube la proporción de benignas a 0.5 / 0.9 / 0.95 …, e informa de precisión y exhaustividad (`ratio-sweep.md`) |
| `ablate` | Quita una a una las características derivadas del UA y de las cabeceras, reproduce e informa de la contribución de cada una al veredicto de IA (`ablation.md`). `--list` muestra las variantes |
| `--out` | Destino de salida (por defecto `eval/runs/<hora UTC>`) |
| `--compare` / `--fail-on-regression` | Comparación con la ejecución anterior / código de salida 1 si hay empeoramiento. Si las dos ejecuciones difieren en sus condiciones (sha256 del conjunto de datos, proveedor LLM, detectores activos, número de reglas Sigma cargadas, umbrales, lotes), se consideran "no comparables" y el código de salida es 3 |
| `--allow-mismatch` | Compara y evalúa el empeoramiento aunque las condiciones difieran (las diferencias se muestran como advertencia) |
| `--speed` | 0 = lo más rápido posible, 1 = tiempo real, 10 = 10 veces más rápido |
| `--enable-detector` / `--disable-detector` | Fuerza la activación / desactivación de un detector |
| `--keep-work` | Conserva la base de datos temporal de la evaluación |
| `import-artex --since` / `--until` | Importa solo los registros de ARTEX de este intervalo (segundos unix o ISO 8601; UTC si no hay desfase) |
| `import-artex --split-gap-minutes` | Por host, inicia una nueva sesión (con su propia IP de origen) donde el registro se interrumpe N minutos o más. Por defecto no se divide |
| `--drain-timeout` | Segundos de espera para el triaje en cola tras la reproducción (por defecto 600 mock / 900 live) |
| `sweep` | Sensibilidad de la atribución a IA a un comportamiento de `ai_agent` cada vez (`parallelism`, `think_median`, `browser_ua`, `spec_rate`, `nl_rate`, `nl_vocab`, `canary_rate`, `mutate`, `discovery`, `idor`; `--set` añade parámetros fijos a cada punto). Ver [Laboratorio y evaluación](Lab-and-Evaluation-es) |
| `check-tolerances` | Compara una ejecución del conjunto de la CI (`--profile ci`) con las tolerancias por perfil y los mínimos de detección medium+ por campaña (código 1 si se incumple alguna) |
