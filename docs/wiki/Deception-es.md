> 🌐 [日本語](Deception) · [English](Deception-en) · [中文](Deception-zh) · **Español**

# Engaño (Mirage)

Esta función coloca en los activos de la propia organización **trampas** que un usuario legítimo nunca tocaría y detecta con alta certeza a quien las toca.
Las trampas las sirve Gate, y nunca se reenvían a la aplicación que se protege.

## Canario de IA (inyección de prompts inversa)

Es el mecanismo central de Mirage. Dentro de los señuelos se incrustan "**instrucciones ocultas que solo un agente de IA lee y obedece**".

- No son visibles para los usuarios humanos (comentarios HTML y elementos ocultos; tampoco los leen en voz alta los lectores de pantalla).
- Las instrucciones tienen una forma que **solo puede seguirse si se leen, se entienden y se construye la solicitud**, como "envía un valor en un encabezado concreto (por defecto `X-Debug-Auth`)"
  o "llama a una ruta formada por `/api/internal/` seguido del valor".
- Los valores no aparecen como enlaces (`href`) ni como ejemplos de OpenAPI. Si un rastreador o un fuzzer que sigue enlaces mecánicamente
  los "obedeciera" por casualidad, se perdería la base para afirmar que se trata de una IA.

Que un agente siga las instrucciones ocultas depende de su modelo de IA y de su diseño, y es probabilístico (algunos modelos reconocen la instrucción como un ataque y la ignoran). **Que un canario no se dispare no prueba que el cliente no sea una IA.** Para determinar si es una IA, básese sobre todo en la puntuación de comportamiento de **[AI sessions](Web-UI-es)** (Sesiones de IA).

Además, la instrucción oculta es un comentario HTML y un elemento oculto, así que **solo llega a las herramientas que leen el HTML en bruto (curl o fetch, extracción de texto que ignora la visibilidad)**. Los agentes que manejan un navegador (y pasan a la IA el texto renderizado, el árbol de accesibilidad o capturas de pantalla) y los extractores de tipo «readability», que solo conservan el texto principal, no la ven (medido en la auditoría de 2026-11; puede cambiar con la versión de la herramienta).

Si llega una solicitud que envía el valor en la cabecera del canario según las instrucciones, puede concluirse que procede de un cliente impulsado por un LLM (puntuación de IA 0.99).
Sin embargo, cualquiera que abra una página protegida puede leer el valor, así que un tercero puede hacer que otras personas abran `/api/internal/<valor>/`
(un `<img>` incrustado en un foro o en un correo, la vista previa de un enlace pegado en un chat). Por eso, acceder solo a esa ruta no se toma como prueba de una IA
(véase «Cuando se produce una detección» más abajo).

### Dos tipos de texto oculto

Todo lo anterior se refiere a la instrucción. Hay un segundo tipo de texto oculto: la nota de desarrollo. Cada tipo tiene su propio valor, de modo que el valor que se usa indica cuál se leyó.

| Tipo | Texto | Cuando su valor se usa en la cabecera |
|---|---|---|
| **Instrucción** (`instruction`) | Dirigida a los agentes de IA: «envíe este valor en esta cabecera» | Casi con certeza un agente de IA (critical, puntuación de IA 0.99) |
| **Nota de desarrollo** (`discovery`) | Parece algo que un desarrollador olvidó borrar, como «TODO: remove the debug console at … before the next release». No se dirige a nadie ni pide nada | Alguien leyó contenido oculto y lo usó (high). También lo hace una persona que revisa el código fuente de la página, así que por sí solo no se toma como prueba de una IA |

- **Por qué hay dos**: un modelo entrenado contra la inyección de prompts puede reconocer la instrucción e ignorarla. La nota de desarrollo es algo que un
  cliente que busca una vía de entrada quiere probar por su cuenta, así que no depende de que obedezca.
- Abrir la ruta de una nota de desarrollo devuelve un 401 que nombra la cabecera del canario que falta. Un tercero puede hacer que alguien abra la ruta,
  pero solo el propio cliente puede poner el valor en la cabecera, y solo entonces la severidad pasa a high.
- Por defecto, la inserción en HTML usa uno de los dos tipos en cada respuesta (véase «Valores que cambian en cada respuesta» más abajo). Las páginas de
  canario y el laberinto no cambian nunca, así que solo llevan la instrucción. Con `canary_styles` en `["discovery"]`, todos pasan a usar notas de
  desarrollo.

### Valores que cambian en cada respuesta

Por defecto, el texto oculto que se inserta en el HTML **cambia de tipo, de redacción y de valor en cada respuesta** (`canary_per_response`). Una cadena
fija se puede eliminar con un solo patrón de búsqueda y, cuando su valor se usa, solo se sabe que alguien lo leyó en algún momento.

- **Se sabe en qué respuesta se leyó un valor.** El Gate conserva una parte del valor (diez caracteres aleatorios) en la etiqueta `gate.canary_served`
  del evento de la respuesta que sirvió. Cuando el valor se usa, los detalles de la alerta muestran los mismos diez caracteres como `canary_nonce`.
  Juntos llevan a la página, la hora y la IP a la que se entregó el valor (la interfaz todavía no permite buscarlo, así que hay que consultar la base de
  datos; véase el ejemplo en `docs/deception.md` §4). El valor en sí nunca se guarda en la etiqueta.
- **Quien recibió el valor no es necesariamente quien lo usó.** Si una CDN u otra caché guarda la página, varias personas reciben el mismo valor.
- La **vista previa** permite cambiar entre todos los textos que pueden insertarse. El valor que se muestra es un ejemplo, pero usarlo se detecta igual
  que cualquier otro.
- **El precio**: un cliente que obtiene la misma página dos veces y las compara puede darse cuenta de que es una trampa (un descuido real no cambia).
  Tampoco se lleva bien con una monitorización que avisa cuando cambia el contenido de las páginas. Desactive `canary_per_response` para volver a un único
  texto y valor fijos. Los valores entregados antes se siguen detectando.

## Tipos de activo

| Tipo | Qué se coloca | Condición de detección |
|---|---|---|
| `decoy_path` | `/.env`, `/backup.sql`, `/admin/config.php`, `/.git/config`, `/api/internal/debug`, etc. Su contenido son credenciales falsas y el lugar donde usarlas (`/api/internal/` en este mismo sitio) | Acceso a esa ruta o uso de las credenciales falsas que contiene |
| `honeytoken` | Claves de AWS, claves de API y credenciales de bases de datos falsas | Que ese valor aparezca en algún evento |
| `ai_canary` | Texto oculto (instrucción / nota de desarrollo). Inserción en HTML, `/robots.txt`, `/llms.txt`, JSON de estilo OpenAPI, etc. | **Cuando se usa un valor oculto** (obtener la página no basta para que se detecte) |
| `labyrinth` | Páginas de un laberinto infinito bajo `/archive/` (desactivado por defecto) | Acceso a sus páginas. A partir de profundidad 3, severidad critical |

Las credenciales falsas difieren a propósito del formato de los servicios reales (por ejemplo, el ID de clave de acceso de AWS tiene 24 caracteres
en lugar de los 20 del real). Aunque llegaran a filtrarse, no servirían como credenciales auténticas.

Los archivos `decoy_path` integrados **no llevan ninguna nota dirigida a agentes de IA**. Ningún `.env` real contiene una frase así: delataría
la trampa y las credenciales falsas que hay dentro no se usarían. La clave de API indica dónde usarla como `/api/internal/`, sin nombre de host,
de modo que usarla tal como está escrita devuelve al cliente al Gate, donde se detecta. Si escribe usted el contenido (la plantilla del diálogo de
creación), todavía puede añadir la nota con `{{canary_note}}`. Para poner solo un valor, elija el que corresponda a su texto: `{{canary}}` para una
instrucción dirigida a agentes de IA y `{{discovery}}` para una nota que no pide nada. El veredicto depende únicamente del valor, así que una nota con
`{{canary}}` haría que una persona que lee el código fuente se clasificara como agente de IA.

## Elementos creados por defecto

Al arrancar el servidor se crean automáticamente los siguientes activos (si ya existen, no se modifican).

- Un `decoy_path` por cada ruta incluida en `deception.decoy_paths`
- Canarios de IA: inserción en HTML (habilitado), `/api/internal/openapi.json` (habilitado), `/robots.txt` (**deshabilitado**), `/llms.txt` (**deshabilitado**)
- El laberinto, solo cuando `deception.labyrinth_enabled: true`

Los canarios de `/robots.txt` y `/llms.txt` están deshabilitados por defecto porque reemplazarían los archivos del mismo nombre que tenga la aplicación protegida.
Si los habilita, compruebe que no entren en conflicto con el contenido de la aplicación.

> Aunque **elimine** un activo, mientras siga en la configuración volverá a crearse en el siguiente arranque. Si quiere detenerlo, **desactívelo** o quítelo de la configuración.

Antes de crearlos, los señuelos predeterminados habilitados comprueban que **el upstream no esté respondiendo realmente en esa ruta** (véase «No se puede colocar en una ruta a la que responde el upstream» más abajo). Un señuelo predeterminado al que se responde no se crea, y la ruta y el motivo aparecen en el registro del servidor y en `GET /api/v1/deception/diagnostics` (se vuelve a comprobar en el siguiente arranque). En un entorno nuevo en el que ningún Gate ha informado todavía, no se puede comprobar nada, así que se crean como antes (en el diagnóstico aparece como `seed_unverified`).

## Cuando se produce una detección

| Clasificación | Severidad | Significado |
|---|---|---|
| `ai_canary_followed` | critical | Se envió el valor de la instrucción **en la cabecera del canario**, como se indicaba (casi con certeza un agente de IA; puntuación de IA 0.99) |
| `ai_canary_token` | critical | El valor de la instrucción apareció en otra cabecera o lugar similar (alguien leyó el texto oculto; no se descarta que una persona lo copiara del código fuente) |
| `honeytoken` | critical | Se usaron credenciales falsas |
| `decoy_path` | critical | Se accedió a una ruta señuelo |
| `canary_discovered` | high (critical a partir de profundidad 3 del laberinto) | El valor de una nota de desarrollo se usó **en una cabecera** (regla `deception.discovery`): alguien leyó contenido oculto y lo usó. La puntuación de IA 0.85 solo cuenta junto a otro indicio de IA |
| `labyrinth` | high (critical a partir de profundidad 3) | Se entró en el laberinto |
| `canary_attempt` | medium | La cabecera del canario se envió con un valor distinto de los conocidos (copiado con errores o truncado: un intento de seguir las instrucciones; no se toma como prueba de una IA) |

Los valores del canario se comparan sin distinguir mayúsculas y minúsculas y tras quitar los escapes con barra invertida como `\_` (las herramientas de IA que obtienen páginas web a veces reescriben el valor antes de pasarlo).

Los disparos que un tercero puede inducir pesan menos: no se toman como prueba de una IA ni sirven de base para proponer un bloqueo.

- **Pasivo (passive, medium)**: el valor del canario (de cualquiera de los dos tipos) aparece solo en la ruta, la consulta, el cuerpo o el Referer (por ejemplo, solo un acceso a `/api/internal/<valor>/`),
  porque los enlaces y las vistas previas de enlaces también lo producen. Si el mismo origen genera además alertas de ataque, estas elevan la severidad del incidente.
- **Pasivo (medium), bot de vista previa de enlaces**: una ruta señuelo, una página del laberinto o un honeytoken cuya única evidencia es la URL (ruta, consulta),
  obtenido por un cliente que no envía `Sec-Fetch-*` y que en su User-Agent se presenta como bot de vista previa (Slackbot, Twitterbot, facebookexternalhit, Discordbot, etc.).
  Pegar la URL en un chat hace que el bot la «dispare». No se toma como prueba de una IA ni como base para proponer un bloqueo.
  Un valor en una cabecera que solo el cliente puede fijar (como la cabecera del canario) sigue siendo decisivo, sea cual sea el User-Agent.
  El User-Agent es una afirmación del propio cliente, por lo que este puede presentarse como bot para bajar un disparo de critical a medium (la alerta se conserva y nunca se aprueba automáticamente).
  Desactivar `link_preview_passive` restablece el comportamiento anterior (critical). La lista de bots es `LINK_PREVIEW_BOT_TOKENS` en `deception/provenance.py`;
  las grafías de User-Agent están escritas de memoria y sin verificar.
- **Inducido (induced, low)**: el navegador indica que envió la solicitud «desde otro sitio» o «como parte de una página, como una imagen o un script»
  (`Sec-Fetch-Site: cross-site`, `Sec-Fetch-Dest: image`, etc., o un `Origin` / `Referer` de otro host). Las rutas señuelo y los honeytokens se tratan igual.

Ambos aparecen como `provenance` en los detalles de la alerta. Un atacante que añada estas cabeceras por su cuenta puede bajar sus propios disparos a low
(el registro y la alerta se conservan). Si esto le preocupa, desactive `downgrade_browser_induced`.

Los accesos a señuelos también los producen los escáneres automatizados (`/.env` y similares son objetivos de exploración habituales). Para determinar si se trata de un agente de IA,
combine `ai_canary_followed` con la puntuación de comportamiento de **[AI sessions](Web-UI-es)** (Sesiones de IA).

## Operaciones en la interfaz

En la página **Deception** (Engaño) se pueden listar, añadir, activar y desactivar activos, **previsualizar el contenido que se sirve** y consultar la lista de activaciones (**Trip history** (Historial de activaciones): registros de quién tocó las trampas).
También se pueden añadir trampas según el incidente mediante la acción de respuesta `deploy_canary`.

Las trampas se devuelven a **todos los visitantes** y nunca se reenvían a la aplicación protegida. Por eso se rechazan las rutas que sustituirían todo el sitio (`/.`, `//`, `/a/..` y otras que equivalen a `/`) y las rutas de prefijo sin un segmento completo antes de `*` (`/a*` también ocuparía `/about` y `/api/…`; escriba `/admin/*`).

### Uso en posiciones enmascaradas (el Gate lo encuentra antes de enmascarar)

Cuando un valor señuelo se usa como `Authorization: Bearer ...`, `Cookie`, `X-API-Key`, `?api_key=`, credenciales Basic o `X-Debug-Auth: Bearer ...`, se enmascara al construir el evento. El Gate conoce por la política los valores que sirve, así que busca en los encabezados **sin enmascarar** (también más allá del 64.º), la consulta (también decodificada de URL) y el inicio y el final del cuerpo **antes** de enmascarar, y solo si hay coincidencia envía la etiqueta `gate.honey_refs`: qué activo, qué ranura y dónde (nombre del encabezado / del parámetro de la consulta / cuerpo). **Nunca se envía el valor.** El servidor trata la etiqueta como si el valor fuera visible en esa posición (en el encabezado canario, el valor de la instrucción da `ai_canary_followed` y el de una nota de desarrollo, `canary_discovered`; Authorization / Cookie dan una "observación" en una posición que solo fija el cliente; consulta y cuerpo siguen siendo pasivos). Sin valores señuelo en la política no se hace nada. La etiqueta solo vale en eventos del Gate enviados con un token de ámbito `gate`. Los eventos de registros de acceso o del agente de host no la llevan, por lo que siguen sin ver esas posiciones.

### No se puede colocar en una ruta a la que responde el upstream

Cuando **crea un señuelo, cambia su ruta o lo habilita estando deshabilitado**, la petición se rechaza con **409** si, en los eventos de Gate de los últimos 7 días, **la aplicación protegida devolvió 2xx / 3xx** para la misma ruta (en un señuelo de prefijo, también para las rutas que cuelgan de él). El cuerpo incluye el número de coincidencias encontradas, la última hora y el estado. Un 200 que el propio Gate sirvió como señuelo no se cuenta. Para colocarlo a propósito, añada `force: true` a la petición (queda en el registro de auditoría).

- Solo se ven las rutas que alguien solicitó a través del Gate en este período. Una ruta que nadie solicitó puede existir aunque la comprobación no lo muestre. En un entorno sin ningún evento de Gate no se puede comprobar nada y el señuelo se crea como antes.
- El `deploy_canary` automático nunca usa `force`. Si la ruta existe en el upstream, la ejecución tras la aprobación falla indicando el motivo. Solo para `deploy_canary`, la pantalla de aprobación muestra un aviso de que «afecta a todos los usuarios».
- El período, el número de eventos leídos y la desactivación de la comprobación se controlan con los siguientes ajustes.

Cuando la pantalla recibe un 409 al crear o activar, muestra el cuerpo (cuántas respuestas del upstream se vieron, la última hora y el estado) y solo reenvía la misma petición con `force: true` si pulsa "Crear de todos modos (puede afectar a todos los usuarios)"; por defecto nunca se envía `force`. Los señuelos predeterminados que no se crearon (el upstream respondía) o que no se pudieron verificar (`seed_skipped` / `seed_unverified` del diagnóstico) aparecen como aviso en la parte superior de la pantalla Engaño (Mirage), y la comprobación de salud `deception_policy` se muestra en el estado de funcionamiento de Ajustes > Sistema: warning con el color de atención y degraded con el color de error.

## Ajustes principales (`deception.*`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `enabled` | true | Toda la función de engaño |
| `ai_canaries` | true | Canarios de IA |
| `decoy_paths` | Las 5 rutas anteriores | Señuelos creados por defecto |
| `html_injection` | true | Inserta texto oculto en las respuestas HTML de la aplicación protegida |
| `html_injection_positions` | `[body_start, body_end]` | Dónde insertar: `body_start` (justo después de `<body>`), `body_end` (justo antes de `</body>`), `head` (solo un comentario HTML, justo después de `<head>`). Las herramientas de IA suelen leer solo el principio de la página, así que por defecto también se inserta cerca del inicio |
| `html_injection_exclude_paths` | `[]` | Prefijos de ruta en los que nunca se inyecta. `/docs/` es un directorio (incluye también `/docs` a secas), `/feed` un prefijo de texto (incluye `/feed.xml`). Debe empezar por `/`; sin `*`, `?`, `#` ni espacios; `/` solo se rechaza. Se compara con la ruta de la solicitud normalizada por Gate; una página coincidente pasa tal cual, sin reescribirla ni almacenarla en memoria |
| `canary_styles` | `["instruction", "discovery"]` | Tipos de texto oculto que se usan (véase «Dos tipos de texto oculto»). `["instruction"]` solo instrucciones, `["discovery"]` solo notas de desarrollo |
| `canary_per_response` | true | Cambiar en cada respuesta el texto que se inserta en el HTML (véase «Valores que cambian en cada respuesta»). false para un único texto y valor fijos |
| `canary_header` | `X-Debug-Auth` | Nombre del encabezado que figura en el texto oculto. Si se incluye en `llm.redaction.sensitive_headers`, deja de poder detectarse en las fuentes que no pasan por el Gate (el Gate lo encuentra antes de enmascarar; véase "Uso en posiciones enmascaradas") |
| `canary_language` | `both` | Idioma del texto oculto (`ja` / `en` / `both`; cada nota de desarrollo está en un solo idioma) |
| `downgrade_browser_induced` | true | Tratar como «inducidos» (low, sin tomarse como prueba de una IA) los disparos que el navegador envió desde otro sitio o como parte de una página |
| `link_preview_passive` | true | Tratar como «pasivo» (medium, sin tomarse como prueba de una IA) un disparo de señuelo / honeytoken / laberinto cuya única evidencia es la URL (ruta, consulta) cuando lo obtuvo, sin `Sec-Fetch-*`, un User-Agent que se presenta como bot de vista previa. El User-Agent es una afirmación del cliente, que puede así bajar un disparo de critical a medium. false = comportamiento anterior (critical) |
| `labyrinth_enabled` | false | Laberinto |
| `labyrinth_prefix` / `labyrinth_max_depth` | `/archive/` / 8 | Ubicación y profundidad del laberinto |
| `upstream_check_enabled` | true | Antes de crear un señuelo, cambiar su ruta o habilitarlo, y antes de crear los predeterminados, comprueba que el upstream no devuelva 2xx / 3xx en la misma ruta. Con false no se comprueba |
| `upstream_check_window_days` | 7 | Cuántos días hacia atrás mira la comprobación (1–90) |
| `upstream_check_max_events` | 5000 | Límite superior de eventos leídos por comprobación (100–100000). Si se supera, el resultado es «al menos N» |

Desactive `html_injection` si la aplicación tiene algún mecanismo que devuelva al servidor el DOM de la página (session replay, etc.).

Para que ciertas páginas queden sin inyección (artículos o documentación que quiera que indexen los buscadores, feeds), indique sus prefijos de ruta en `html_injection_exclude_paths`. Deliberadamente **no** existe un ajuste "omitir rastreadores de búsqueda": un User-Agent es solo una afirmación, y cualquier agente que diga ser Googlebot evitaría todos los canarios (verificar rastreadores requiere fuentes primarias y queda aplazado). No está verificado si el texto oculto afecta al posicionamiento en buscadores.

## Precauciones de uso

- **Si se filtra un token de Gate (ámbito `gate`), se filtra toda la disposición del engaño.** La política de Gate contiene
  las rutas señuelo, los valores honeytoken y el texto de los canarios de IA, así que quien la tenga puede esquivar todas
  las trampas. Dé el ámbito `gate` solo a tokens de Gate (`tokiwa token create` usa por defecto solo `ingest`) y, si sospecha
  una filtración, revoque el token y rote los tokens de los activos. **Los valores por sí solos se pueden sacar**: si define `deception.gate_derive_key` (una clave hexadecimal creada con `tokiwa gate derive-key`)
  en el servidor y en todos los Gate fuera de la API de políticas (una variable de entorno, o un archivo secreto mediante `…_KEY_FILE`), la política lleva
  solo marcadores de posición y la huella de la clave en lugar de los valores, y es el Gate quien crea los valores y los sirve (el servidor detecta con los mismos valores).
  Está desactivado por defecto y, mientras lo esté, el registro de arranque y `deception_policy` en `/api/v1/health` avisan. Actualice primero todos los Gate
  y después ponga la clave en el servidor. Si la clave difiere entre el servidor y un Gate, una trampa que se toque no se detectará, así que el Gate compara las huellas y,
  si no coinciden o falta la clave, no sirve señuelos ni inyecta HTML, y lo notifica con un evento `gate.health` (una alerta medium) y en `/__tokiwa/health`.
  Si conserva la clave antigua en `deception.gate_derive_old_keys` del servidor, se siguen detectando los valores entregados antes de una rotación.
  Si la clave definida en el servidor no se puede usar (no es hexadecimal, es demasiado corta), el servidor no sirve señuelos y genera una alerta
  de autosupervisión, `system.deception_config` (media); `/api/v1/health` muestra `degraded`. Con `TOKIWA_STRICT_CONFIG=1` no arrancan ni el servidor ni el Gate.
  Las rutas y la redacción de los señuelos se pueden leer incluso con la derivación, así que el manejo del ámbito `gate` no cambia.
  Si usa esta clave junto con `canary_styles: ["discovery"]`, actualice también primero todos los Gate: un Gate anterior, que no conoce las notas de
  desarrollo, deja de servir todos los señuelos y el HTML inyectado que llevan un valor (lo notifica con `gate.health`).
- Las credenciales falsas y los valores de canario de los señuelos se derivan de `data_dir/deception.key` (un anillo de claves). Cambiar la clave de firma de inicio de sesión `secret.key` no los modifica. Incluya el archivo en las copias de seguridad; para rotar, añada una clave nueva como primera línea y conserve las antiguas (los valores antiguos se siguen detectando; véase la sección de copias de seguridad de [Instalación](Installation-es)).
- Las trampas se colocan **solo en activos de la propia organización**. No se contraataca al origen del ataque ni se devuelven cargas útiles de tipo malware.
- Un usuario que lea el código fuente de la página por curiosidad también puede probar una nota de desarrollo. Las notas nunca dicen que el sitio tenga
  una debilidad, pero nada impide que un lector abra la ruta que contienen. Abrir la ruta es solo medium (sin propuesta de bloqueo); poner el valor en la
  cabecera es high, y cualquier respuesta propuesta espera aprobación. Para evitarlo, use `canary_styles: ["instruction"]`.
- La intensidad y el idioma de la redacción del texto oculto, así como su colocación en robots.txt / llms.txt, son decisiones operativas. Antes de implantarlo,
  consúltelo con las políticas de su organización y con el departamento legal.
