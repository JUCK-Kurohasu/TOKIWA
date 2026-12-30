> 🌐 [日本語](Web-UI) · [English](Web-UI-en) · [中文](Web-UI-zh) · **Español**

# Guía de la interfaz web

La interfaz de TOKIWA se abre en `http://<servidor>:8788`. La barra lateral izquierda se divide en 5 grupos.
Con los botones de la esquina superior derecha se puede cambiar el **idioma de visualización (japonés / English)** y el **tema claro / oscuro**.
Las alertas y los incidentes se actualizan en tiempo real (SSE).

Las fechas y horas siempre llevan el nombre de la zona horaria (por ejemplo `11/11/2026, 09:43:09 GMT+9`). El botón del reloj de la esquina superior derecha
(muestra `JST`, `UTC`…) cambia la **zona horaria de visualización (local del navegador / UTC)**; la elección se recuerda en cada navegador. Al pasar el ratón
sobre una hora también se muestra el valor ISO 8601 en UTC (por ejemplo `2026-11-11T00:43:09.000Z`). La API, la vista de datos sin procesar (JSON), el Gate y los registros usan siempre UTC.
El periodo personalizado de la pantalla Events (eventos) también se interpreta en la zona horaria de visualización.

> La interfaz web solo está disponible en japonés e inglés. En esta wiki, las etiquetas de la interfaz se citan en inglés y en negrita,
> con su traducción al español entre paréntesis la primera vez que aparecen en cada página.

## Roles (permisos)

| Rol | Qué puede hacer |
|---|---|
| `viewer` | Solo lectura. El cuerpo de las peticiones, las query strings, los valores de cabeceras, las líneas de comandos y los prompts de los eventos se muestran enmascarados (`[redacted: analyst role required]`). Por defecto no puede usar el copiloto (`copilot.min_role`) |
| `analyst` | Además de la lectura: ejecutar triajes, actualizar incidentes, **aprobar, rechazar y revertir acciones de respuesta**, editar los activos de engaño, etc. |
| `admin` | Todo. Gestión de usuarios, tokens de API, canales de notificación y configuración del LLM |

El usuario creado inicialmente en la página **/setup** (configuración inicial) es `admin`. Los usuarios se añaden en **Settings → Users** (Configuración → Usuarios).

Un inicio de sesión dura 12 horas por defecto (`server.token_ttl_minutes`). **Log out** (cerrar sesión, arriba a la derecha) cierra las sesiones de ese usuario en **todos los dispositivos**. Cambiar la contraseña o el rol de un usuario también cierra sus sesiones, por lo que debe volver a iniciar sesión. Los administradores pueden cerrar las sesiones de otro usuario en todos los dispositivos con **Revoke sessions** (revocar sesiones) en **Settings → Users** (por ejemplo, si se sospecha que se robaron sus credenciales).

## Monitor (Monitorización)

### Dashboard (Panel)

Ofrece una visión global de las últimas 24 horas. Las señales procedentes de agentes de IA se muestran en **morado**.

- Tarjetas superiores: **Alerts (24h)** (número de alertas, por severidad), **Open incidents** (incidentes abiertos), **AI agent sessions (24h)** (número de sesiones de agentes de IA),
  **LLM cost (today)** (costo del LLM de hoy y presupuesto), **Pending actions** (**acciones de respuesta pendientes de aprobación**) y **KEV matches** (número de coincidencias entre vulnerabilidades con explotación conocida (KEV) y activos)
- Actividad: evolución de eventos y alertas (de 6 horas a 7 días)
- Feed en directo: nuevas alertas, incidentes y propuestas de acción de respuesta llegados desde que se abrió la página
- Principales orígenes, principales reglas, incidentes recientes

### Alerts (Alertas)

Lista de los resultados de detección individuales. Puede filtrarse por estado, severidad, categoría, IP de origen y puntuación de IA.
En la vista de detalle se pueden consultar los eventos en que se basa (evidencias) y el resultado del triaje del LLM, y volver a ejecutar el triaje manualmente.
En el detalle de la alerta, **Token / sensor that delivered the evidence** muestra los tokens y sensores que enviaron los eventos de evidencia (los 200 más recientes), igual que en Response más abajo.

Al cambiar el estado a **False positive (falso positivo)** se abre un diálogo para decidir qué ocurre con las repeticiones (el cambio masivo de la lista hace lo mismo).

| Opción | Efecto |
|---|---|
| Valor del servidor (preseleccionado) | Durante `detection.fp_suppress_hours` (168 h por defecto), la misma detección (misma regla, firmas coincidentes, ruta y origen) se suma a esta alerta en lugar de crear una nueva. No hay triaje, notificación ni vinculación a incidentes |
| No suprimir | Las repeticiones crean alertas nuevas como siempre |
| Suprimir durante unas horas / de forma permanente | Cambia la duración (permanente = hasta levantarla) |
| Suprimir para cualquier origen | La misma clase de detección en esa ruta y parámetro se silencia desde cualquier origen. También se pierde a un atacante que use la misma forma, así que úselo solo para entradas legítimas de muchos orígenes cambiantes |

Las firmas nuevas, otro parámetro o una severidad mayor no se suprimen. El detalle de una alerta marcada como falso positivo muestra
la supresión creada a partir de ella (caducidad, cuántas ha contenido) y un botón **Lift (levantar)**. Volver a cambiar el estado desde falso positivo también la levanta (tras una confirmación).

### Suppressions (Supresiones y listas de permitidos)

Las supresiones de repeticiones de alertas marcadas como falso positivo y las **listas de permitidos (allowlists)** para análisis de vulnerabilidades
y pruebas de carga autorizados (filtro por tipo, mostrar caducadas / levantadas). Las detecciones suprimidas no crean alertas nuevas, triaje, notificaciones ni propuestas de respuesta. **Lift** requiere `analyst` o superior.

**Create allowlist (crear lista de permitidos)** es solo para `admin`. Son obligatorios el CIDR de origen y la duración en horas; el ID de regla y la ruta son opcionales. **Dejar el CIDR vacío** crea una excepción de ruta (abajo).

- La duración tiene como máximo `detection.allowlist_max_hours` (720 h por defecto). No se pueden crear listas permanentes.
- Se rechazan rangos más amplios que IPv4 /8 o IPv6 /32.
- El tratamiento es "Record as info" (por defecto: sigue en la lista, sin triaje, notificación ni propuestas) o "Don't record" (solo se cuenta).

- **Excepción de ruta (sin origen)**: deje el CIDR vacío e indique **el ID de regla y la ruta** (no se puede crear una excepción de todas las reglas ni de todas las rutas). Cuando una función de un CMS o de una página para compartir código da falsos positivos, evita apagar el detector en todo el sitio. Puede acotarse por «ubicación» (query / body / header / path / cookie) y «nombre del parámetro» (distingue mayúsculas; si la misma petición tiene un hallazgo en otro parámetro, la excepción no se aplica y se genera la alerta). La duración es obligatoria, la creación queda en el registro de auditoría y los aciertos se ven en la tabla. **No se puede crear para reglas de engaño / canario de IA (`deception.*`, `ai_canary`) y nunca se aplica a ellas.** En esa ruta la misma técnica de un atacante también queda invisible; mantenga la duración al mínimo.
- Tasa de falsos positivos: bajo la pestaña de detectores de la página **Rules** se muestra la tasa por regla (últimos 7 / 30 / 90 días). Solo cuenta las alertas que un analista marcó como falso positivo, así que queda por debajo de la real.

### AI sessions (Sesiones de IA)

Unidades de comportamiento (sesiones) agrupadas por **origen + huella del cliente**. A partir de las características del comportamiento
se estima si se trata de "agente de IA / escáner automatizado / humano / legítimo" y se asigna una puntuación de IA.

- Lista: puntuación de IA, clasificación, número de solicitudes, tasa de errores, número de rutas, duración
- Detalle: cronología de las solicitudes. El intervalo desde la solicitud anterior (ms) se colorea en bandas "ráfaga / intermedio / espera de razonamiento / largo",
  lo que permite ver el ritmo **ráfaga → pausa → ráfaga** característico de los agentes de IA. También se muestra el desglose de la puntuación (qué características influyeron).
- Sitios con varias personas detrás de una IP: con `gate.credential_ref_key` en el Gate ([Referencia de configuración](Configuration-es)), cada credencial que el sitio acepta se evalúa por separado.
  Una credencial sin solicitudes sospechosas tiene su propia sesión, y **Credentials** (Credenciales) en el detalle enlaza con la sesión compartida de esa dirección. Una sesión compartida con
  indicios de ataque se evalúa, como hasta ahora, con las solicitudes de todos.

### Hosts (Equipos)

Información de los hosts enviada por TOKIWA Agent. Pestañas: **Ports** (Puertos; lista de puertos en escucha), **Baselines** (Líneas base; lista de permitidos) y **Sensors** (Sensores).
Los puertos en escucha que no figuran en la línea base se detectan como "desviación".

La pestaña **Sensors** (`GET /api/v1/sensors/status`) muestra el estado de cada sensor.

- **Desfase del reloj**: por sensor y dataset, la diferencia entre la hora del evento y la hora en que lo recibió el servidor. «ahead» (adelantado) es un límite inferior seguro: el reloj va adelantado al menos ese valor.
  «behind» (retrasado) **no permite distinguir entre un reloj lento y un retraso de entrega** (la reproducción tras una parada del agente, un log leído desde el principio y los logs que se escriben al terminar una conexión, como Zeek conn / Suricata flow, dan el mismo valor).
  «unknown» (desconocido) indica que no hubo eventos durante la ventana de medición; no significa que todo esté normal. Este estado está en la memoria del servidor (worker) y un reinicio lo vacía
  (la hora de «measured from events received since …» —medido a partir de los eventos recibidos desde …— en la pantalla es donde empieza). «alerting» (en alerta) marca un estado en el que se ha superado el umbral durante al menos el tiempo configurado.
- **Fuentes de log**: para cada log que el agente sigue, el retraso (bytes sin leer), el número de líneas, los errores del analizador, los bytes perdidos y la cantidad sin leer al arrancar. Los bytes perdidos son un **límite inferior** (el valor real puede ser mayor);
  cuando la pérdida al arrancar es «unknown», el agente no pudo determinarla. La hora del informe es la del reloj del agente, y cuando los informes se interrumpen un tiempo (3 veces el intervalo de informe, como mínimo 3 minutos) se muestra como «stale» (obsoleto).

## Investigate (Investigación)

### Copilot (Copiloto)

Chat que permite hacer preguntas en lenguaje natural sobre los datos de TOKIWA (por ejemplo: "¿Qué orígenes se han clasificado hoy como agentes de IA?").
Las herramientas que puede usar el copiloto son **de solo lectura**: no puede cambiar la configuración ni ejecutar acciones de respuesta. Si no se ha configurado un LLM,
las respuestas son simuladas (mock).

Como el LLM podría seguir instrucciones que un atacante haya colocado en la telemetría, los enlaces de las respuestas se tratan así:

- Los enlaces internos de TOKIWA solo se abren en la misma pestaña si apuntan a pantallas conocidas (alertas, incidentes, sesiones, eventos…).
- Los enlaces externos solo se pueden pulsar si son páginas https de sitios permitidos (NVD, MITRE, CISA, JVN, OSV, FIRST), y junto a la etiqueta se muestra el nombre de host real.
  El resto se muestra como texto no pulsable, junto con su nombre de host y "link disabled" (enlace desactivado).
- Si una etiqueta tiene forma de URL pero no coincide con el destino real, se muestra la advertencia "label and destination differ" (la etiqueta y el destino no coinciden).
- Un enlace a una URL que apareció en un resultado de herramienta de la misma conversación (telemetría como el cuerpo y la ruta de los eventos, que un atacante puede escribir) no se puede pulsar,
  aunque esté en un sitio permitido (se muestra el motivo como "link disabled: from a tool result" (enlace desactivado: procede de un resultado de herramienta)). Lo mismo ocurre cuando el LLM une en una sola URL un `host` + `path` que un evento devuelve como campos separados.
  Las diferencias de esquema (http / https), lo que va después de `#`, las mayúsculas del nombre de host y una `/` final se consideran la misma URL.
  Cuando el servidor no pudo listar todas las URL (más de 500), actúa del lado seguro y desactiva todos los enlaces externos.
  La misma regla se aplica al reabrir una conversación guardada. También se incluyen los enlaces de referencia que devuelve `lookup_vuln` (ábralos desde la pantalla de vulnerabilidades).
  Si no lo necesita, ponga `copilot.block_tool_result_urls: false`.

Un administrador puede cambiar los sitios permitidos en tiempo de ejecución desde "Link domains" (Dominios de enlaces), abajo a la izquierda en la pantalla del Copiloto (uno por línea; se registra en el registro de auditoría como
`copilot.link_policy.update`). El formato es el mismo que el de `notify.allowed_hosts` de las notificaciones: `example.com` es solo ese host
y `.example.com` es ese dominio y todos sus subdominios. No se pueden usar comodines (`*`), direcciones IP, esquemas, puertos ni rutas.
Los sufijos públicos como `.co.jp` y los alojamientos compartidos como `.github.io` no se pueden añadir en esta pantalla (en el archivo de configuración sí se puede, pero
no se recomienda). "Reset to default" (Restablecer valores por defecto) vuelve a `copilot.link_allowed_domains`. La API es `GET/PUT/DELETE /api/v1/copilot/link-policy`
(GET para todos los usuarios, PUT/DELETE para administradores).

### Incidents (Incidentes)

Agrupaciones de alertas relacionadas por origen, sesión y entidad.

- Lista: severidad, estado, **Actor attribution** (Atribución del actor: agente de IA / humano / escáner, etc.), puntuación de IA
  (la atribución la deciden las reglas y el comportamiento. Solo cuando las reglas no pueden atribuir se usa el veredicto del LLM, y
  solo para elevarla a agente de IA / escáner; un veredicto del LLM de «humano» o «benigno» no la cambia)
- Detalle: fase del ataque (kill chain: reconocimiento → acceso inicial → …), triaje del LLM (resumen, fundamentación, acción de respuesta recomendada),
  "evidencias de participación de IA" señaladas por el LLM y alertas relacionadas. Permite asignar el **Assignee** (Responsable) y actualizar el **Status** (Estado).
- «Orígenes por ASN» en el detalle: si hay datos de ASN configurados (`detection.asn_csv_files`), las direcciones de origen del incidente se listan por ASN. Es **solo visualización**: un ASN contiene muchos usuarios no relacionados, por lo que no implica el mismo actor ni es base para una respuesta. Si no está configurado, lo indica.

El servidor verifica que las evidencias citadas en el triaje del LLM (ID de evidencia) correspondan a eventos que existen realmente.

### Events (Eventos)

Búsqueda de los eventos sin procesar ingeridos. Puede filtrarse por tipo, dataset, IP de origen, host, periodo y palabra clave (ruta / User-Agent).

Si una ruta, un User-Agent, una cabecera o un cuerpo contiene **caracteres invisibles o que alteran el orden de visualización**
(el control bidireccional U+202E, el de ancho cero U+200B…), cada uno se muestra como `⟨U+202E⟩` en color de advertencia y la fila o el evento
recibe la insignia "Contains invisible / bidi control characters" (contiene caracteres invisibles o de control bidireccional). Así se evitan trucos
como mostrar `invoice⟨U+202E⟩fdp.exe` como `invoiceexe.pdf`. La vista de datos sin procesar (JSON) los muestra como `\u202E`.
Solo cambia la visualización; las búsquedas y los filtros usan la cadena original. Se aplica a la lista de eventos, el detalle de eventos,
la evidencia de alertas, el detalle de sesiones y las respuestas y resultados de herramientas del copiloto.

Los eventos que llegaron mientras quedaba poco espacio libre en el almacenamiento (etiqueta `storage_degraded`) muestran «Stored without its body because storage was nearly full» (guardado sin su cuerpo porque el almacenamiento estaba casi lleno)
(no se guardan el registro en bruto, el cuerpo de la solicitud, las cabeceras ni el prompt del LLM; la detección se ejecutó sobre el evento completo antes de guardarlo).
Las conexiones semiabiertas (SYN_RECV) del sensor de host llegan no como conexiones individuales sino como un evento de **resumen** por puerto. La pantalla también lo muestra como «resumen de SYN_RECV»,
con el número de nuevas, el total de conexiones semiabiertas de ese puerto, el número de orígenes distintos y orígenes de ejemplo (hasta 8; no todos), y el origen (source) está vacío
(el origen de una conexión semiabierta se puede falsificar). Estas dos notas se muestran en la lista de eventos y en el detalle de eventos.

## Intelligence (Inteligencia)

### Intelligence

Información de vulnerabilidades y resultados de su cotejo con los activos. Pestañas: **Vulnerabilities** (Vulnerabilidades; integración de KEV / EPSS / NVD / JVN / OSV / GHSA),
**Asset matches** (Coincidencias con activos), **Advisories** (Avisos; recomendaciones priorizadas por el LLM), **News** (Noticias; RSS), **Web research**
(Investigación web; investigación de 0day con el LLM) y **Sources** (Fuentes; estado de las fuentes). Más detalles en [Inteligencia de vulnerabilidades](Threat-Intel-es).

Los avisos que GHSA / OSV retiraron (por ser erróneos, duplicados, etc.) se marcan con la insignia **Withdrawn (retirado)** en la lista y el detalle
de vulnerabilidades y en las coincidencias con activos (se retiró la vulnerabilidad completa y las exposiciones basadas en ella se cerraron automáticamente).
Si solo se retiraron algunos avisos y quedan datos de otras fuentes como NVD, la insignia indica **Partly withdrawn (retirado en parte)**. Al pasar el ratón
se ven los ID de los avisos retirados y sus fechas. La insignia indica el estado de la vulnerabilidad; no demuestra por qué se cerró una exposición concreta
(el motivo del cierre automático conserva su texto habitual).

### Assets (Activos)

Aquí se registran los hosts que se deben proteger y el software que se ejecuta en ellos (nombre del producto, versión, CPE). Los activos registrados se usan para el cotejo
con la información de vulnerabilidades y para priorizar los incidentes (si corresponden a una entrada de KEV).

Al activar **Protect from blocking** (proteger del bloqueo) en la pantalla de edición (desactivado por defecto; `analyst` o superior), se rechazan los bloqueos que se solapan con las direcciones IP de este activo en cada etapa: propuesta, ejecución y entrega a Gate.
Los bloqueos que ya están activos se revierten (en 30 segundos). El cambio pasa por un cuadro de confirmación y se aplica por separado de guardar el formulario (queda en el registro de auditoría).
Como hay casos en los que se quiere bloquear un servidor propio comprometido, actívelo solo en los activos que lo necesiten. Los activos con él activado muestran «Protected from blocking» (protegido del bloqueo) en la lista.

### Rules (Reglas de detección)

- **Detectors** (Detectores): activación / desactivación de los detectores integrados (firmas de ataques web, comportamiento de IA, engaño, puertos, etc.)
- **Sigma rules** (Reglas Sigma): gestión de reglas en formato Sigma (25 incluidas + las añadidas). Cuando una de las 14 reglas
  web incluidas coincide con una petición en la que también alerta el detector web integrado del mismo tipo, ambas se fusionan
  (una sola alerta, registrada en `details.corroborated_by`); si el detector está activado pero no alerta, la alerta de la regla
  se registra como low. La regla conserva su propia severidad solo mientras ese detector está desactivado
- **LLM proposals** (Propuestas del LLM): reglas propuestas por el LLM a partir de la información de vulnerabilidades. **No se activan automáticamente**: se revisan y se adoptan

## Respond (Responder)

### Response (Respuesta)

Lista de las acciones de respuesta propuestas por el LLM, las reglas y los usuarios. Pestañas: **Awaiting approval** (Pendientes de aprobación) / **Active** (Activas) / **History** (Historial) / **Suppressions** (Supresiones: objetivos marcados como "no volver a proponer" al rechazar o revertir; aquí se levantan).
Aprobar, rechazar y revertir requiere el rol `analyst` o superior. Más detalles en [Respuesta (flujo de aprobación)](Response-es).

Información que se muestra antes de aprobar (en el diálogo de aprobación y en las tarjetas pendientes de aprobación; para más detalles, vea «Información que se muestra antes de aprobar» en [Respuesta](Response-es)):

- **Ampliación del TTL por escalones**: si hubo un bloqueo anterior sobre el mismo objetivo, muestra «TTL ampliado a X por ser el bloqueo N.º N». Las propuestas aprobadas automáticamente no se amplían, y también se indica.
- **Estimación del impacto**: el número de otras sesiones, el número de otros User-Agent y el número de usuarios que iniciaron sesión con éxito («unknown» si no hay eventos de autenticación; no significa 0 usuarios). Cuando se supera un umbral, indica que la propuesta no es apta para la aprobación automática (es una posible dirección compartida, no una certeza). Cuando se llega al tope de la agregación, la cifra es un límite inferior.
- **Derivado de X-Forwarded-For**: avisa cuando el origen de la evidencia se decidió a partir de X-Forwarded-For. La cabecera se puede falsificar.
- **Una ruta que no pasa por Gate**: cuando el objetivo aparece también en un dataset que no pasa por Gate, muestra «esta ruta no pasa por Gate, así que no se bloquea» (una agregación en el momento de la propuesta).
- **Historial de ampliaciones del vencimiento**: el historial de ampliaciones del vencimiento de una acción activa por `response.extend_on_evidence` (desactivado por defecto) (dentro del desplegable de la tarjeta en las pestañas Active / History).

Al abrir el enlace desde una notificación o desde «Unreached notifications» (notificaciones no entregadas) en **Settings → Notifications** (`/response?action=<ID>`), esa acción aparece en la parte superior de la pantalla.

El diálogo de aprobación muestra **qué token de API y qué sensor enviaron las evidencias** de la alerta que origina la acción (para una acción vinculada solo
a un incidente, hasta 5 de sus alertas), a partir de las etiquetas `ingest.token` / `ingest.token_id` de los eventos. También se muestra el sensor_id sustituido
por la vinculación del token (`ingest.claimed_sensor_id`). Si las evidencias contienen **telemetría de Gate / engaño procedente de un token sin el ámbito gate**
(`ingest.trust=low`), aparece un aviso de posible falsificación: con un token robado se pueden falsificar la IP de origen y los señuelos pisados, así que confirme el origen
en los registros de Gate u otros sensores antes de aprobar. Los eventos sin etiquetas de procedencia (datos anteriores a las etiquetas o generados dentro de TOKIWA) se muestran como "No provenance record".

### Deception (Engaño)

Gestión de señuelos, honeytokens, canarios de IA y laberintos, y registro de las veces que alguien los ha tocado (activaciones, en inglés *trips*).
También se puede previsualizar el contenido que se sirve. Más detalles en [Engaño (Mirage)](Deception-es).

## System (Sistema)

### LLM

- **Settings** (Configuración): proveedor, modelos (rápido / profundo; desplegable para Anthropic), presupuesto diario, idioma de salida, clave de API (solo escritura). Incluye el botón **Connection test** (Prueba de conexión)
- **Usage** (Uso): costo diario, número de llamadas y número de tokens (por finalidad)
- **Call log** (Registro de llamadas): log de auditoría de todas las llamadas al LLM. Los administradores también pueden ver el texto enmascarado de las entradas y las respuestas

Más detalles en [Configuración de LLM y costos](LLM-es).

### Settings (Configuración; solo administradores)

**Users** (Usuarios), **API tokens** (Tokens de API; para sensores, se muestran una sola vez al crearlos), **Notifications** (Notificaciones; Webhook / Slack / Discord / correo electrónico),
**System** (Sistema; versión, entorno, base de datos y estado del proveedor de LLM, detectores, hash de configuración, estado de disponibilidad (readiness), retención de datos, lista de trabajos en segundo plano y ejecución manual).
El hash de configuración es un hash corto de la configuración estática (entorno, archivo de configuración, valores por defecto):
los servidores con el mismo hash usan la misma configuración (de los secretos solo cuenta si están definidos, no su valor; el
registro de arranque muestra el mismo valor como `config_hash=`; #206).

**Unreached notifications** (notificaciones no entregadas; solo administradores), bajo **Notifications**, es un registro por canal de las solicitudes de aprobación y similares que no llegaron (por defecto «en reenvío + abandonadas»).
Muestra el canal, la notificación, el estado, el número de intentos, el siguiente intento y el último error, y las vinculadas a una acción incluyen un enlace a la pantalla de Response. «Given up» (abandonada) significa que no llegó a ese canal.
Los valores por defecto del reenvío y de la agrupación de las solicitudes de aprobación de la misma campaña (`notify.outbox_*` / `notify.proposal_group_seconds`) figuran en el desplegable de la misma tarjeta
(los valores actuales los decide la configuración del servidor y no se pueden cambiar desde la pantalla).

**Readiness** (estado de disponibilidad; `GET /api/v1/health/ready`) en la pestaña **System** muestra si el servidor puede aceptar telemetría ahora mismo, como la lista de comprobaciones devuelta
(los nombres de las comprobaciones no son fijos. Cada llamada hace una pequeña escritura en la BD, y la pantalla se actualiza cada 60 segundos). **Data retention** (retención de datos;
`GET /api/v1/retention/status`) muestra si el borrado periódico está activado, el espacio libre (los estados de presión y de degradación), la última ejecución y los días de retención (0 significa sin límite).
El botón **Estimate of what would be removed** (estimación de lo que se eliminaría) cuenta cuántas filas se borrarían si el borrado se ejecutara ahora (no borra nada, y en una BD grande puede tardar hasta unos 60 segundos, por lo que solo se ejecuta cuando se pulsa).
Cuando el espacio libre muestra «not measured» (no medido), fuera de SQLite no se ha configurado `retention.max_db_mb` ni `retention.disk_path`.
