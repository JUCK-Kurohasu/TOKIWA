> 🌐 [日本語](Installation) · [English](Installation-en) · [中文](Installation-zh) · **Español**

# Instalación y operación (Docker Compose)

Es la configuración para uso habitual, cercana a producción. Una sola imagen Docker contiene el servidor (API + interfaz web + trabajos en segundo plano) y
todos los roles: Gate, Agent y el simulador. Si solo quiere probarlo en su máquina, [Inicio rápido](Quick-Start-es) es más sencillo.

## Requisitos

- Docker Engine **25 o superior**, Docker Compose **v2.24 o superior**
- x86_64 o arm64 (la compilación en arm64 aún no está verificada)
- Memoria: desde unos 512 MB a escala de laboratorio

## Instalación

```bash
git clone https://github.com/JUCK-Kurohasu/TOKIWA.git tokiwa && cd tokiwa
cp .env.example .env     # Descomente solo las líneas necesarias
make up                  # = docker compose -f deploy/compose.yaml --env-file .env up -d --build --wait
```

1. Cree el primer administrador en <http://localhost:8788/setup>. La página pide un **Setup code** (código de configuración): está en el log de arranque (`docker compose -f deploy/compose.yaml logs tokiwa`, que muestra una URL con el código) o se obtiene con
   `docker compose -f deploy/compose.yaml exec tokiwa cat /data/setup-code` (de un solo uso; con la CLI:
   `docker compose -f deploy/compose.yaml exec tokiwa tokiwa user create admin --role admin`; la contraseña se introduce de forma interactiva).
2. Si usa un LLM, escriba `ANTHROPIC_API_KEY=...` en `.env` (si no se define, funciona con el LLM simulado, mock).
3. Por defecto solo se publica en `127.0.0.1:8788`. Para exponerlo en la LAN se usa `TOKIWA_BIND=0.0.0.0` en `.env`, pero
   **no lo publique sin TLS**: coloque delante el proxy inverso que se describe más adelante.

> ⚠️ **No habilite ajustes con un valor vacío** (lo que significa una cadena vacía depende del ajuste). Deje comentadas las opciones que no use.
> La clave de firma `TOKIWA_SERVER__SECRET_KEY` se genera automáticamente en el primer arranque si no se define (o está vacía); una clave definida necesita al menos 32 caracteres.

Compruebe `.env` tras editarlo (informa de erratas y de variables que el servidor no recibiría; muestra `ok` si está bien):

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/.env:/tmp/.env:ro" tokiwa:local config check-env /tmp/.env   # tras make up (la imagen existe)
```

### Ejecutar solo con docker

```bash
make docker              # docker build -f deploy/Dockerfile -t tokiwa:local .
docker run -d --name tokiwa --init -p 127.0.0.1:8788:8788 -v tokiwa-data:/data tokiwa:local
```

### Endurecimiento por defecto (compose)

Sistema de archivos raíz de solo lectura (solo se escribe en `/data` y `/tmp`), eliminación de todas las capabilities,
`no-new-privileges`, usuario no root (uid/gid 10001) y rotación de logs (10 MB × 5).
También hay un límite de procesos (`pids_limit: 512`). PostgreSQL conserva solo las capabilities que necesita al arrancar (CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID)
y se ejecuta con `no-new-privileges`. Por defecto no se fija límite de memoria ni de CPU (uno demasiado bajo haría caer TOKIWA en pleno ataque).
Para fijarlos, ajuste a su host `TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS` (servidor) y `TOKIWA_GATE_MEM_LIMIT` / `TOKIWA_GATE_CPUS` (Gate) en `.env` (p. ej. `2g` / `2`).
Los servicios de TOKIWA y el victim del laboratorio (`lab/compose.yaml`) tienen el mismo endurecimiento.

### Cómo pasar los secretos

Ningún contenedor recibe todo `.env`. El servidor tokiwa solo recibe **las variables que lee** (ajustes `TOKIWA_*`, `ANTHROPIC_API_KEY`, `*_FILE`, variables de proxy...) que haya definido en `.env`; la contraseña del superusuario de PostgreSQL, el token del Gate y las variables propias de Compose no le llegan. Las variables fuera de esa lista (p. ej. una contraseña de correo con nombre propio) van en `server.env`, en la raíz del repositorio.
El contenedor del Gate, que recibe el tráfico de ataque, solo recibe las variables que usa, como `TOKIWA_GATE__*` (no tiene la clave de firma JWT, la clave de la API del LLM ni la contraseña de la base de datos).

Las variables de entorno se ven con `docker inspect`, así que las claves de API y similares también pueden pasarse como archivos.
`TOKIWA_<AJUSTE>_FILE=<ruta>` (por ejemplo `TOKIWA_LLM__ANTHROPIC_API_KEY_FILE`, `TOKIWA_DATABASE__URL_FILE` o `ANTHROPIC_API_KEY_FILE`)
lee el valor de un archivo. `deploy/compose.secrets.example.yaml` muestra cómo hacerlo con los secrets de Compose. Haga que el usuario del
contenedor (uid 10001) pueda leer los archivos y elimine los mismos valores de `.env` (si están los dos, el servidor no arranca).
Detalles: `docs/deploy.md` §5.

```bash
cp deploy/compose.secrets.example.yaml deploy/compose.secrets.yaml
install -d -m 700 secrets && (umask 077 && "${EDITOR:-vi}" secrets/anthropic_api_key)
sudo chown 10001:10001 secrets/anthropic_api_key
docker compose -f deploy/compose.yaml -f deploy/compose.secrets.yaml --env-file .env up -d
```

## Ejecutar otros roles con la misma imagen

Si el primer argumento del contenedor es uno de `serve gate agent sim eval intel user token version`, se ejecuta como comando `tokiwa`.

```bash
# Token de API para sensores (se muestra una sola vez)
docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create gate-1 --scope ingest --scope gate

# Gate (perfil gate de compose; defina TOKIWA_GATE__INGEST_TOKEN y TOKIWA_GATE__UPSTREAM en .env)
docker compose -f deploy/compose.yaml --env-file .env --profile gate up -d

# Sensor de host (usa los espacios de nombres de PID / red del host para ver sus puertos y procesos)
# Pase el token en un archivo env con permisos 600, /etc/tokiwa/agent.env (una línea: TOKIWA_AGENT__INGEST_TOKEN=tkw_...)
docker run -d --name tokiwa-agent --pid host --network host -e TOKIWA_HEALTHCHECK_URL=none \
  --env-file /etc/tokiwa/agent.env -v /var/log/nginx:/var/log/nginx:ro tokiwa:local agent run
```

- **No pase los tokens de API como argumentos de línea de comandos, como `--token tkw_...`.** Los argumentos son visibles para otros usuarios
  del mismo host mediante `ps`, y para los administradores de Docker mediante `docker inspect`. Use `--token-file` para Gate (se vuelve a leer
  cuando cambia) y la variable de entorno `TOKIWA_AGENT__INGEST_TOKEN` para Agent (`--env-file` o el `.env` de compose). Los pasos están en `docs/deploy.md` §4.
- A los roles sin HTTP (agent / sim) se les añade `TOKIWA_HEALTHCHECK_URL=none`. La comprobación de estado de Gate es
  `http://127.0.0.1:8080/__tokiwa/health`.
- Agent puede necesitar privilegios equivalentes a root para leer la información de procesos de otros usuarios (la imagen no se ejecuta como root).
  Si el objetivo es supervisar el host, lo más sencillo es instalarlo directamente en el host. Más detalles en [Conexión de sensores](Sensors-es).

## Cambiar a PostgreSQL

**En producción se recomienda PostgreSQL** (el perfil `postgres` del compose incluido; si no configura nada, se usa SQLite). SQLite serializa las escrituras, así que bajo carga se producen conflictos de escritura (`database is locked`) y **pueden faltar registros de auditoría del LLM** (TOKIWA guarda en memoria las filas que fallaron y las reintenta, y cuenta su costo en el presupuesto diario, pero solo puede retener hasta un límite, y se pierden si el proceso se cae; ver «Registros de auditoría que faltan y presupuesto» en [Configuración de LLM y costos](LLM-es)). SQLite está pensado para laboratorios, entornos pequeños y un solo proceso. Defina lo siguiente en `.env` y ejecute `make up`.

```bash
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=<salida de openssl rand -hex 24>
TOKIWA_DB_APP_PASSWORD=<otro valor>
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
```

- El servidor se conecta con su propio rol `tokiwa_app`: propietario de la base de datos pero no superusuario (se crea automáticamente al inicializar un volumen nuevo; `POSTGRES_USER` es el administrador y no se pasa al servidor). Para un volumen ya inicializado, vea `docs/deploy.md` §8.
- Las tablas se crean automáticamente al arrancar. PostgreSQL no se expone al host (solo dentro de la red de compose).
- **Todavía no existe una herramienta de migración de datos** de SQLite a PostgreSQL (se empieza con una base de datos nueva).

## Detrás de un proxy inverso

- **Publíquelo en la raíz de un dominio (o subdominio)**. La publicación en una subruta como `/tokiwa/` no está soportada.
- Defina `TOKIWA_SERVER__BASE_URL=https://tokiwa.example.internal` (se usa, por ejemplo, en los enlaces de las notificaciones).
- Para las actualizaciones en tiempo real (SSE: `/api/v1/stream`), **desactive el búfer y alargue el tiempo de espera**.
  La interfaz se conecta con un ticket de un solo uso válido 60 segundos (`?ticket=`) en la URL, no con su token de sesión (JWT). Por precaución, excluya esta ruta del registro de acceso del proxy (`access_log off;` en el ejemplo siguiente).
- Si el proxy está en otro host u otro contenedor, defina `FORWARDED_ALLOW_IPS=<IP/CIDR del proxy>`.

Ejemplo de nginx:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name tokiwa.example.internal;
    client_max_body_size 32m;                  # Para los lotes de ingesta de los sensores (igual que server.max_ingest_body_bytes)

    location /api/v1/stream {
        access_log off;                        # la URL lleva un ticket de un solo uso (?ticket=)
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        proxy_pass http://127.0.0.1:8788;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Ejemplo de Caddy:

```caddyfile
tokiwa.example.internal {
    reverse_proxy 127.0.0.1:8788 {
        flush_interval -1
    }
}
```

Si añade en el proxy una capa de autenticación como SSO, tenga en cuenta que `/api/v1/ingest/events` y `/api/v1/gate/policy`, que usan los sensores,
se autentican con tokens de API: excluya esas rutas o haga que los sensores apunten directamente a :8788 a través de la red interna.

## Copia de seguridad y restauración

En una configuración SQLite, `tokiwa backup create --out DIR` toma en un solo comando la base de datos (una copia consistente con la API de copia en línea), `secret.key`, `deception.key`, `gate-policy-signing.key`, `gate-policy-signing-mldsa65.key` y `llm.key` y `audit-subject.key` (la clave de los hashes de auditoría de `tokiwa data purge|export`, #236) (si existen) y un manifiesto (revisión, SHA-256), y comprueba `integrity_check` y el número de usuarios. Se verifica con `tokiwa backup verify DIR` y se restaura con `tokiwa backup restore DIR` (**tras detener el servidor**. Una base de datos con usuarios no se sobrescribe sin `--force`, e incluso cuando se sobrescribe, los archivos originales se conservan como `*.before-restore-*`). Para más detalles, vea «tokiwa backup» en [CLI](CLI-es) y `docs/deploy.md` §7. **Esta copia contiene en texto plano la clave de firma JWT, el anillo de claves de Deception y los hashes de contraseñas y tokens.** Los archivos se crean con permisos 600 y los directorios con 700, pero TOKIWA no los cifra, así que cifre la copia antes de sacarla del host. En una configuración con PostgreSQL no se toma la base de datos (se rechaza salvo que se indique `--keys-only`); use `pg_dump`. Lo que sigue es el procedimiento para hacer lo mismo a mano.

Hay que guardar dos cosas: la **base de datos** y la **clave de firma `secret.key`** (ambas en `/data`). Si se pierde `secret.key`,
las sesiones iniciadas dejan de ser válidas (los tokens de API no se ven afectados, porque se guardan como hashes en la base de datos).
Guarde también el anillo de claves de engaño `deception.key` (también en `/data`). Si se pierde, cambian las credenciales falsas y los valores de canario de los señuelos, y los valores que un atacante ya obtuvo dejan de detectarse ([Engaño](Deception-es)).

Guarde también la clave de firma de políticas de Gate `gate-policy-signing.key` (también en `/data`; se crea con la primera entrega de políticas). Si se pierde, un Gate que haya fijado la clave pública rechaza el servidor hasta que se le dé la nueva clave pública ([Conexión de sensores](Sensors-es), "Firma de la política").

SQLite funciona en modo WAL, así que no copie el archivo directamente mientras está en funcionamiento; use la API de copia de seguridad en línea.

```bash
C="docker compose -f deploy/compose.yaml"
$C exec -T tokiwa python -c "import sqlite3; s=sqlite3.connect('/data/tokiwa.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
mkdir -p backups
$C cp tokiwa:/data/backup.db  "backups/tokiwa-$(date +%F).db"
$C cp tokiwa:/data/secret.key "backups/secret-$(date +%F).key"
$C cp tokiwa:/data/deception.key "backups/deception-$(date +%F).key"
$C cp tokiwa:/data/gate-policy-signing.key "backups/gate-policy-signing-$(date +%F).key"
$C exec -T tokiwa rm /data/backup.db
```

Para restaurar, reemplace los archivos con el servicio detenido.

```bash
$C stop tokiwa
$C cp backups/tokiwa-YYYY-MM-DD.db  tokiwa:/data/tokiwa.db
$C cp backups/secret-YYYY-MM-DD.key tokiwa:/data/secret.key
$C cp backups/deception-YYYY-MM-DD.key tokiwa:/data/deception.key
$C cp backups/gate-policy-signing-YYYY-MM-DD.key tokiwa:/data/gate-policy-signing.key
$C run --rm --entrypoint sh tokiwa -c 'rm -f /data/tokiwa.db-wal /data/tokiwa.db-shm'
$C start tokiwa
```

Con PostgreSQL, use `pg_dump -Fc` / `pg_restore` y guarde `secret.key`, `deception.key` y `gate-policy-signing.key` por separado.

## Actualización

```bash
git pull
make up                  # Recompila y reemplaza (se conserva el volumen /data)
```

La base de datos lleva una revisión del esquema. Cuando hace falta un esquema más nuevo, el servidor **no arranca** y lo indica:
`the database schema is at revision 0001, this TOKIWA needs 0002 ... run tokiwa db upgrade`. Entonces:

```bash
# primero una copia de seguridad (ver "Copia de seguridad y restauración")
docker compose -f deploy/compose.yaml --env-file .env stop tokiwa
docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade
make up
```

- Para migrar automáticamente al arrancar, ponga `TOKIWA_DATABASE__AUTO_UPGRADE=true` en `.env`.
- Una base de datos anterior al versionado del esquema (TOKIWA anterior a esta versión) se actualiza automáticamente en el primer arranque (sin pasos manuales).
- **No se puede hacer downgrade**. Para volver a un TOKIWA anterior, restaure la copia hecha antes de la migración (un TOKIWA anterior rechaza una base migrada por uno más nuevo).

## Comandos auxiliares de desarrollo y operación (make)

| Comando | Descripción |
|---|---|
| `make dev` | Arranca a la vez la API (:8788, recarga automática) y la interfaz (:5173) |
| `make test` / `make lint` / `make build` | Pruebas / lint / compilación de la interfaz |
| `make up` / `make down` / `make logs` | Arranque, parada y logs de `deploy/compose.yaml` |
| `make lab` | Arranque del laboratorio (`lab/compose.yaml`) |
| `make seed` | Envía eventos sintéticos de demostración al servidor local (destino solo localhost) |
| `make docker` / `make docker-smoke` | Compilación de la imagen / prueba de humo |
