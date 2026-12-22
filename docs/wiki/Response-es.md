> 🌐 [日本語](Response) · [English](Response-en) · [中文](Response-zh) · **Español**

# Respuesta (flujo de aprobación)

Cuando TOKIWA detecta una amenaza, **propone** acciones de respuesta, pero **no ejecuta nada hasta que una persona lo aprueba**.
Todos los bloqueos tienen caducidad (TTL) y pueden revertirse.

## Ciclo de vida

```
proposed (propuesta) ──aprobar──▶ approved ──ejecución correcta──▶ active (activa) ──vencimiento──▶ expired
    │                                │                                 └──revertir──▶ reverted
    └──rechazar──▶ rejected          └──ejecución fallida──▶ failed
```

| Operación | Quién | Observaciones |
|---|---|---|
| Proponer | LLM (triaje) / reglas / usuario | Si ya existe una propuesta del mismo tipo y para el mismo objetivo, no se crea otra. Mientras espera aprobación se añade el motivo; tras la aprobación el motivo queda como se aprobó y la nueva propuesta se registra aparte ("propuestas recibidas tras la aprobación") |
| Aprobar / rechazar | `analyst` o superior | Al aprobarla, se ejecuta de inmediato |
| Revertir | `analyst` o superior | Acciones en estado `active` que admiten reversión |
| Vencimiento | Automático (comprobación cada 30 segundos) | Se levanta al superar el TTL |

Todas las operaciones quedan registradas en el log de auditoría.

## Tipos de acción de respuesta

| Tipo | Objetivo | Qué ocurre |
|---|---|---|
| `block_ip` | IP / CIDR | Gate devuelve 403 a ese origen |
| `rate_limit` | IP / CIDR | Gate limita el número de solicitudes por minuto (60 por defecto). Si se supera, devuelve 429 |
| `tarpit` | IP / CIDR | Gate retrasa las respuestas (2000 ms por defecto, máximo 30 segundos) |
| `deceive` | IP / CIDR | Gate sustituye por señuelos todas las respuestas a ese origen |
| `nftables_block` | Una sola IP | La añade a un set de nftables del host (**deshabilitado por defecto**) |
| `deploy_canary` | Ruta | Despliega activos de engaño (señuelos, honeytokens, canarios de IA) |
| `notify` | — | Envía a los canales de notificación |
| `webhook` | — | Envía un JSON de formato fijo a un webhook configurado |

Las acciones de respuesta que afectan a Gate se aplican la próxima vez que Gate obtiene la política. El Gate la obtiene cada `policy_refresh_seconds` (5 segundos por defecto, con una variación de ±10 %),
por lo que **desde la aprobación hasta que el bloqueo surte efecto pasan como máximo unos 5,5 segundos** (por defecto; medido en el laboratorio, unos 4–8 segundos). Que una petición pase justo después de la aprobación no es un fallo.
Un Gate que no puede conectar con el servidor sigue funcionando con la política anterior, así que en ese caso el retraso no tiene límite superior.
**Una acción aprobada que aparece como «Active» (activa) no se aplica hasta que un Gate obtiene la política.** Para acortar el intervalo, reduzca `TOKIWA_GATE__POLICY_REFRESH_SECONDS` del Gate
(y el mismo ajuste en el servidor) (mínimo 0,5 segundos). El coste es que en cada obtención el servidor construye la política y escribe un registro de obtención, así que
la carga crece en proporción a «número de Gates ÷ intervalo». Por el contrario, si lo alarga, alargue también `response.enforcement_grace_seconds` (60 segundos por defecto); si no,
saltará por error la alerta «bloqueado pero sigue pasando». Para más detalles, véase [Conexión de sensores](Sensors-es) y el §9 de `docs/gate.md`. Tenga en cuenta que un bloqueo solo afecta a las peticiones que pasan por un Gate;
las rutas que no pasan por él (despliegues que solo ingieren registros, acceso directo que esquiva el Gate) no se bloquean.

Cada tarjeta de la pantalla Response (respuesta) muestra si un Gate ha aplicado la acción.

| Indicación | Significado |
|---|---|
| No Gate to apply it (ningún Gate que la aplique) | Ningún Gate ha obtenido la política. La acción no se aplica |
| Approved (not applied yet) (aprobada, aún sin aplicar) | Hay un Gate, pero no ha obtenido la política desde la aprobación |
| Applied by n Gate(s) (hh:mm) (aplicada por n Gates) | Número de Gates que obtuvieron la política tras la aprobación y hora de la última obtención |
| … none has polled for over N min (sin consultas desde hace más de N min) | Aplicada, pero esos Gates han dejado de obtener la política (pueden estar detenidos) |

La pestaña «Active» muestra también el estado general de los Gates (cuántos están consultando y cuáles se han detenido). Un Gate se considera detenido tras
`max(120 s, gate.policy_refresh_seconds × 12)` sin consultar. La misma información está disponible en `GET /api/v1/gate/status`.
Los Gates se distinguen por «token + dirección de origen», así que varios Gates detrás de un mismo proxy inverso cuentan como uno.

## Corroboración de las propuestas de bloqueo

Una propuesta `block_ip` (una recomendación del LLM o el veredicto por reglas) sigue siendo `block_ip` solo si hay un disparo de engaño / canario de IA, un veredicto de actor por reglas `automated_scanner` o `ai_agent` (el veredicto del propio LLM no cuenta, porque la telemetría que lee puede llevar instrucciones escritas por el atacante), o alertas de ataque en **dos o más rutas distintas**. Si no, **se rebaja a una propuesta `rate_limit`** y su motivo dice «sin corroboración». Un usuario normal que pega texto técnico muchas veces en un mismo campo de texto ya no se propone para bloqueo (el número de alertas o de reglas no cuenta como corroboración). Un atacante humano que trabaja en una sola ruta también recibe `rate_limit`, así que el analista debe crear el bloqueo si hace falta. Las propuestas siguen esperando la aprobación humana. `triage.block_requires_corroboration: false` restaura el comportamiento anterior. Los rangos de `triage.no_proposal_cidrs` se detectan y registran, pero no reciben propuesta (vacío por defecto).

## Salvaguardas

1. **Nada se ejecuta sin aprobación**. El proceso de ejecución solo acepta filas aprobadas (con aprobador y hora de aprobación).
   Esto se garantiza mediante pruebas (todas las combinaciones de tipo × origen de la propuesta, aprobaciones simultáneas, inspección estática del código).
2. **El texto libre del LLM no llega al sistema de ejecución**. El ejecutor solo recibe el tipo validado, IP / CIDR normalizados, parámetros tipados y el TTL.
   No se generan cadenas de comandos de shell.
3. La validación de propuestas rechaza objetivos como los siguientes:
   - Valores que no pueden interpretarse como IP / CIDR (nombres de host, valores que contienen `;`, etc.)
   - Rangos demasiado amplios (más amplios que /16 en IPv4 o que /48 en IPv6; por ejemplo, `0.0.0.0/0`)
   - Los que se solapan con los **objetivos protegidos** (`response.protected_cidrs`; por defecto `127.0.0.0/8`, `::1/128`)
   - Las direcciones IP del propio servidor (`response.protect_server_addresses`, activado por defecto)
4. Justo antes de la ejecución se **vuelve a validar** con la configuración vigente (por ejemplo, si se añade un objetivo protegido después de la propuesta, la acción pasa a `failed`).
5. **Las acciones activas también se vuelven a comprobar con la configuración vigente.** Una acción que cae en un rango añadido después a `response.protected_cidrs` (u opciones similares) se retira de la política en la siguiente consulta del Gate y pasa a `reverted` en 30 segundos (o al reiniciar), con `response.auto_revert` en el registro de auditoría.

> 💡 Se recomienda encarecidamente añadir a `response.protected_cidrs` las IP de los equipos de administración, de los sistemas de monitorización y de los balanceadores de carga ascendentes.

## TTL (periodo de validez)

- 60 minutos por defecto (`response.default_ttl_minutes`), máximo 7 días (`response.max_ttl_minutes`). Los valores que superan el máximo se recortan.
- Al vencer, se levanta automáticamente.
- **Un reincidente recibe un TTL más largo (activado por defecto)**. Si en los últimos 30 días (`response.ttl_escalation_lookback_days`) se ejecutó y venció una acción del mismo tipo sobre el mismo objetivo, el TTL de la n-ésima vez crece según los escalones (`response.ttl_escalation_steps_minutes`; por defecto 60 → 360 → 1440 minutos, repitiendo el último valor). Se **escribe en el motivo de la propuesta**, por ejemplo «segundo bloqueo → TTL 360 minutos», de modo que quien aprueba ve el valor antes de aprobar. Las acciones rechazadas, fallidas y revertidas no se cuentan. Una propuesta cuyo TTL fijó explícitamente una persona no se modifica. **La ampliación por escalones no se aplica a las propuestas aprobadas automáticamente** (para que no haya ampliaciones sin que una persona las vea). Se puede desactivar con `response.ttl_escalation_enabled: false`.
- **Ampliación mientras continúa el ataque (desactivada por defecto)**: si se activa `response.extend_on_evidence` y llega evidencia de una alerta nueva para el mismo objetivo que una acción activa de Gate, el vencimiento se amplía hasta «ahora + el TTL base» (como máximo `max_ttl_minutes` desde la ejecución). Las ampliaciones quedan en el registro de auditoría (`response.extend`). Los bloqueos de nftables no se amplían.

## Información que se muestra antes de aprobar

Una propuesta sobre un objetivo de red incluye los hallazgos reunidos en el momento de crearla (se registran en el `result` de la API y en el motivo de la propuesta, para poder comprobarlos en la pantalla de aprobación).

- **Estimación del impacto**: en las últimas 24 horas (`response.impact_window_hours`), el número de otras sesiones, el número de User-Agent distintos y el número de usuarios que iniciaron sesión con éxito desde la misma IP. Si alguno supera un umbral prudente (`impact_max_sessions` 10, `impact_max_user_agents` 4, `impact_max_login_users` 1), la propuesta **no se aprueba automáticamente** y se añade una advertencia. Es una válvula de seguridad para las IP compartidas (VPN públicas, salidas de Tor, NAT de la nube) que no figuran en `shared_cidrs`. El número de usuarios que iniciaron sesión con éxito solo se cuenta si hay eventos de autenticación en la telemetría (si no, es «desconocido»).
- **Derivado de X-Forwarded-For**: si el origen de la evidencia se decidió a partir de `X-Forwarded-For` (la etiqueta `gate.peer_ip` de Gate difiere del origen), se añaden la marca `xff_derived` y el texto de motivo «derivado de X-Forwarded-For». La cabecera se puede falsificar. Un Gate con `gate.trust_forwarded_for` activado, `gate.trusted_proxies` vacío y escuchando en todas las direcciones registra una advertencia de error al arrancar (no se ha cambiado el comportamiento por defecto).
- **Una ruta que no pasa por Gate**: si los eventos de la misma IP incluyen un dataset distinto de `gate.*` (como nginx.access), la propuesta lleva «esta ruta no pasa por Gate, así que no se bloquea» con la lista de datasets.

> 💡 Recomendamos limitar la aprobación automática a `tarpit` / `rate_limit` / `deceive` y no a `block_ip`. Un bloqueo tiene un gran impacto si afecta a usuarios ajenos detrás de una IP compartida.

## Proteger activos del bloqueo

En cada activo del inventario de activos se puede activar «Protect from blocking (proteger del bloqueo)» (`protected_from_block`, desactivado por defecto). Un objetivo que se solape con la IP de un activo que lo tenga activado se rechaza en todas las etapas (propuesta, ejecución y entrega), igual que con `protected_cidrs` (el motivo indica el nombre del activo), y las acciones ya activas se revierten en 30 segundos. Está desactivado por defecto porque hay casos en los que se quiere bloquear un servidor propio comprometido. En las alertas originadas en Suricata / Zeek, solo el atacante (`attacker_ip`) puede ser objetivo de una acción; el lado víctima (`victim_ip`) y el origen de una alerta de IDS cuyo atacante se desconoce, no.

## Aprobación automática (desactivada por defecto)

Se puede omitir la aprobación solo para determinados tipos. Funciona únicamente cuando se habilitan **los dos ajustes**.

```yaml
response:
  auto_approve_enabled: true
  auto_approve_actions: ["rate_limit", "tarpit"]   # Solo los tipos enumerados aquí
```

En las acciones de respuesta aprobadas automáticamente, el aprobador se registra como `policy`. La aprobación automática de bloqueos (`block_ip`) debe decidirse con cautela, porque un falso positivo tiene un impacto grande.

Cuando **todos** los eventos de evidencia son de baja confianza (`ingest.trust=low`: `gate.*` / `deception.*` desde un token sin el ámbito gate), no se crean en absoluto propuestas de reglas, LLM ni políticas (registro de auditoría `response.propose_dropped_low_trust`; un token de ingesta normal puede escribir eventos con cualquier IP de origen, #40). Una persona puede proponer manualmente; esa propuesta nunca se aprueba automáticamente.

Una acción propuesta por el LLM queda pendiente aunque la aprobación automática esté activada, salvo que establezcas `response.auto_approve_llm_proposals: true` (por defecto false; registro de auditoría `response.auto_approve_withheld`, `reason: llm_proposal`). El modelo lee telemetría que un atacante puede influir, por lo que por defecto no se ejecuta sin una persona.

Cuando el LLM propone un bloqueo, una limitación de tasa o similar en un incidente con varias IP de origen, la propuesta no se crea si el objetivo no está respaldado por la evidencia del propio incidente (una alerta cuyo origen sea esa IP, o esté dentro del rango propuesto, como un /24 o /64, con eventos de evidencia que realmente provengan de ella); registro de auditoría `response.propose_dropped_unsupported_target`. Los incidentes de un solo origen y las propuestas de reglas o personas no cambian.

Si la única evidencia es algo que un tercero puede hacer que un navegador provoque, la acción queda pendiente aunque la aprobación automática esté activada (registro de auditoría `response.auto_approve_withheld`). Incluye las activaciones de engaño "inducidas" (p. ej. con un `<img>` en una página de terceros) o "pasivas" (solo valores alcanzables mediante un enlace), y las alertas cuyas peticiones de evidencia parecen todas inducidas por el navegador (p. ej. la sonda de archivos sensibles que provoca `<img src="…/.env">`).

> La "aprobación por dos personas", en la que el proponente y el aprobador deben ser personas distintas, todavía no se exige en v0.1 (está previsto añadirla como opción de configuración en la próxima fase de desarrollo). Una acción aprobada por el mismo usuario que la propuso en la interfaz se marca como "Autoaprobada", y lo aprobado (motivo, objetivo, TTL, etc.) queda en el registro de auditoría y en el registro de la acción.

## Rechazo, reversión y supresión (detener nuevas propuestas)

En los diálogos de rechazo y reversión se puede elegir qué ocurre con las "nuevas propuestas para este objetivo".

| Opción | Propuestas de reglas / LLM del mismo tipo para el mismo objetivo | Aprobación automática |
|---|---|---|
| No suprimir (por defecto) | Se siguen proponiendo | **No durante 24 horas** (`response.auto_approve_cooldown_minutes`, 0 lo desactiva) |
| No volver a proponer durante N horas / nunca | **No se crean** (`response.propose_suppressed` en el registro de auditoría; tampoco se envía la notificación de solicitud de aprobación) | No |

- Los objetivos IP / CIDR coinciden por solapamiento (una IP dentro de un /24 suprimido, o un CIDR más amplio que contiene una IP suprimida, también coinciden). Un tipo de acción distinto se trata por separado.
- Una propuesta que una persona hace manualmente se sigue creando aunque esté suprimida (nunca se aprueba automáticamente).
- Las supresiones se consultan y levantan en la pestaña **Supresiones** de la página de respuesta (API: `GET /api/v1/response/suppressions`; para levantarla, `POST /api/v1/response/suppressions/{id}/lift`).
- Para suprimir de antemano la IP de un NAT compartido o de un servicio de monitorización, use `POST /api/v1/response/suppressions`.

## Bloqueo con nftables (opcional)

Sirve para detener también el tráfico que no pasa por Gate. **Está deshabilitado por defecto** y, mientras no se habilite, falla siempre.
TOKIWA no crea tablas, sets ni reglas; solo añade y elimina elementos de los sets, por lo que el administrador debe prepararlos de antemano.

```bash
nft add table inet tokiwa
nft add set inet tokiwa blocklist  '{ type ipv4_addr; flags timeout; }'
nft add set inet tokiwa blocklist6 '{ type ipv6_addr; flags timeout; }'
nft add chain inet tokiwa input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet tokiwa input ip  saddr @blocklist  drop
nft add rule inet tokiwa input ip6 saddr @blocklist6 drop
```

Después, defina `TOKIWA_RESPONSE__NFTABLES_ENABLED=true`. Compruebe en su distribución la sintaxis anterior y los permisos necesarios
para ejecutarlo sin ser root (`CAP_NET_ADMIN`, etc.) (aún no verificado).

## Notificaciones

Si registra Webhook / Slack / Discord / correo electrónico en **Settings → Notifications** (Configuración → Notificaciones), se envían notificaciones en los siguientes casos.

| Desencadenante | Condición |
|---|---|
| Creación de alerta | Severidad igual o superior al mínimo del canal (las alertas de automonitorización `system.*` van a todos los canales sea cual sea su severidad: `notify.system_alerts_ignore_min_severity`) |
| Creación de incidente | Ídem |
| Actualización de incidente | Solo cuando aumenta la severidad |
| Propuesta de acción de respuesta | Se envía como solicitud de aprobación (puede desactivarse con `notify.notify_action_proposals`) |

- Un mismo contenido se envía como máximo una vez cada 10 minutos (`notify.dedup_minutes`). No obstante, se envía si la severidad aumenta.
- **Cuando no llega una solicitud de aprobación**: si Slack u otro servicio devuelve 429, un timeout o 5xx y la solicitud de aprobación no llega, nadie puede aprobar y la acción se detiene. Por eso solo las solicitudes de aprobación se conservan en la cola de salida (outbox) de la BD y se reenvían con intervalos cada vez mayores (de 30 segundos hasta 1 hora como máximo, con variación aleatoria). Pasado `notify.outbox_give_up_hours` (24 horas por defecto) se abandona, se marca como `failed` y queda en el registro de auditoría. Los fallos que el reenvío no puede arreglar (401, 404, etc.) son `failed` desde el principio. Un administrador puede consultar las notificaciones en reenvío y las abandonadas con la API `GET /api/v1/notify/outbox` (la pantalla llegará más adelante). La cola no guarda la URL del webhook ni las contraseñas; se leen de la configuración actual del canal en el momento de enviar. En raras ocasiones una notificación puede llegar dos veces (cuando agotó el tiempo pero en realidad se había entregado).
- **Las solicitudes de aprobación de la misma campaña se envían agrupadas**: la primera se envía de inmediato, y las que se añadan dentro de `notify.proposal_group_seconds` (60 segundos por defecto; 0 para no agrupar) para la misma campaña (o el mismo incidente si no hay) se combinan en un solo mensaje, «N nuevas solicitudes de aprobación». Las propuestas aparecen una a una en la pantalla y se pueden aprobar o rechazar por separado. Solo se agrupa la notificación.
- El idioma de las notificaciones se define con `notify.language` (`ja` / `en` / `both`). Los enlaces usan `notify.public_ui_url`.
- Por defecto, las solicitudes de aprobación solo incluyen el tipo de acción, el objetivo, el TTL, el proponente y el enlace a la interfaz. Los motivos escritos por el LLM y los resúmenes de incidentes pueden ser manipulados por un atacante y contener datos personales, por lo que solo se incluyen con `notify.include_summary=true`. Para omitir las IP de origen, configure `notify.include_source_ip=false`. En Slack, Discord y correo, las URL del texto dejan de ser enlaces (`hxxps://`) y se desactiva el formato de Discord.
- **Protección contra SSRF**: solo se admiten destinos http / https y no se siguen redirecciones. Por defecto, se rechaza el destino si la resolución de nombres
  da una dirección privada (loopback, red interna, metadatos de la nube, etc.). También se pueden limitar los hosts permitidos
  con `notify.allowed_hosts`. La conexión va directamente a la dirección comprobada, así que aunque tras la comprobación la respuesta de DNS se cambie a una dirección interna, no llega (protección contra DNS rebinding; el Host, el nombre TLS y la verificación del certificado siguen usando el nombre de host original). Lo mismo vale para los destinos de correo (cuando se activa `notify.smtp_block_private`). Si se usa un proxy de entorno (`HTTPS_PROXY`), el proxy hace tanto la conexión como la resolución de nombres, por lo que no se puede fijar la dirección.
- Se recomienda no guardar la contraseña del correo en la base de datos y pasarla mediante `password_env` (nombre de una variable de entorno). Solo se aceptan nombres `TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*` y los que figuren en `notify.smtp_password_envs` (la configuración propia de TOKIWA `TOKIWA_*__*` y las claves de API como `ANTHROPIC_*` se rechazan aunque se listen). Si antes usaba otro nombre, renombre la variable o añádala a `notify.smtp_password_envs` (de lo contrario el envío falla con una explicación).
- Un canal con nombre de usuario (SMTP AUTH) requiere STARTTLS o SSL. Vuelva a introducir la contraseña al cambiar el host, el puerto o el usuario (y los valores de cabecera del webhook al cambiar la URL).
