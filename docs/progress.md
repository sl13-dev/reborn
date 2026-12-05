# Estado del proyecto

Última actualización: 2026-12-04.

Leyenda: **Implementado** · **Simulado** (probado con mocks) · **Validado real**
(probado con servicios reales) · **Pendiente** · **Bloqueado**.

> **Alta del worker sin llavero (2026-12-04)** — **Implementado**:
> `coordinator join` guarda la credencial emitida en `coordinator.token` y la
> configuración en `worker.json`. También verifica credenciales de worker
> existentes con `REBORN_COORDINATOR_TOKEN[_FILE]`. Probado con servicios
> locales y mocks. La guía de despliegue incluye ambos flujos para Docker.

> **Varias cuentas Usenet y detección de spool (D39, 2026-12-04)** — **Simulado**.
>
> - Hasta cinco cuentas por equipo con rol de subida, descarga o ambos. Las
>   cuentas de subida publican a la vez. Un trabajo NZB usa la primera cuenta
>   de descarga o la principal de subida. Los trabajos terminan al confirmar
>   la publicación de sus segmentos. La comprobación de Omicron se ejecuta en
>   segundo plano con una cuenta de lectura dedicada, opcional, en
>   **Ajustes → Comprobador** (escritorio y web) o `setup usenet --role checker`.
> - El worker toma la huella de esa cuenta al guardarla y al iniciar si falta
>   una medida fresca. Actualiza la medida a diario. El coordinador recibe los
>   números de artículo, la fecha, un indicador Highwinds y un identificador
>   aleatorio por cuenta. El dominio y el nombre de usuario quedan en el equipo.
> - **`GROUP` medido con servidores reales** en el mismo momento, según
>   las mediciones de referencia aportadas. Los números
>   corresponden a Tweaknews (`newshosting.tweaknews.eu`), Newshosting y
>   Easynews, respectivamente.
>
> | Grupo | Tweaknews | Newshosting | Easynews |
> |---|---:|---:|---:|
> | `alt.binaries.boneless` | …36851580 | …36851580 | …36851581 |
> | `alt.binaries.misc` | …62518494377 | …62518494376 | …62518494378 |
> | `alt.binaries.test` | …28467488505 | …28467488505 | …28467488507 |
>
> - **`STAT` medido con servidores reales** (40 000 artículos por prueba),
>   en artículos/s. El tamaño de lote de producción es 500.
>
> | Proveedor | 1 conn, lote 200 | 1 conn, lote 1 000 | 4 conn, lote 200 | 4 conn, lote 500 | 4 conn, lote 1 000 | 10 conn |
> |---|---:|---:|---:|---:|---:|---:|
> | Easynews | 478 | 450 | 2 155 | 3 506 | 3 968 | 6 304 |
> | Newshosting | 51 | 136 | — | — | — | ~1 000 |

> **Validado real (AllDebrid, 2026-11-29)** — sin publicar nada en Usenet:
> - Autenticación con la API (`reborn check`): cuenta premium reconocida; error
>   `AUTH_BAD_APIKEY` con clave ficticia procesado correctamente.
> - Resolución de un enlace de hoster (1fichier) con nombre y tamaño (5,47 GB).
> - Descarga en streaming a memoria (`reborn probe`): 512 MB a ~29 MB/s y
>   100 MB a ~35 MB/s con un aumento de RSS de sólo 2–3 MB.
> - **HTTP Range real**: el servidor de descarga anuncia `Accept-Ranges` y ETag,
>   y reabrir a mitad devuelve exactamente los mismos bytes (reanudación posible).
>
> Pendiente de validación real: publicación NNTP (sin cuenta Usenet con
> permiso de publicación) y el ciclo completo AllDebrid → Usenet → NZB.

> **Rendimiento NNTP medido con servidor real (2026-11-30)** — `Engine` con
> origen en memoria publicando en `alt.binaries.test` (pruebas de 30 s, TLS):
> - 8 conexiones: ~371 Mbps con BBR y ~175 Mbps con CUBIC (igual que Nyuu
>   proporcionalmente).
> - Buffer de escritura de 256 KiB + artículo en una sola escritura (D34):
>   +47 % y +63 % por conexión con CUBIC, comparando ambas versiones a la vez.

> **Descarga de trabajos NZB en paralelo + reparto adaptativo (D35, 2026-12-01)** — **Simulado**:
> antes, ~1 MB/s reales por pedir los artículos de uno en uno. Banco simulado
> (`cargo test --release -p reborn-worker --test nzb_bench -- --ignored --nocapture`,
> 768 MiB, 50 conexiones), en MB/s:
>
> | Escenario | 20/80 fijo | 50/50 fijo | Adaptativo |
> |---|---|---|---|
> | Servidor lento por artículo | 11,4 | 25,8 | 26,1 |
> | Bajada limitada por conexión | 8,9 | 18,6 | 22,3 |
> | Latencia de red alta | 10,6 | 12,9 | 12,7 |
> | Subida lenta | 11,4 | 15,2 | 15,2 |
>
> **0.1.6 contra usenet.farm real (2026-12-01)**: arrancó a ~11,7 MB/s y se
> atascó a los 14 s. Al mover conexiones de subida a bajada se abrían las
> nuevas antes de cerrar las viejas y se superaba el límite de la cuenta: el
> servidor dejó de responder en esas conexiones (bytes sin ACK) y todos los
> lotes posteriores quedaron esperando. Corregido: cada conexión abierta,
> de cualquier lado, consume una ficha de un total igual a `max_connections`,
> las conexiones de bajada sobrantes se cierran en ≤ 250 ms y las de bajada
> tienen un tiempo de espera de 20 s. Test de regresión con un servidor que
> rechaza lo que supere el límite (falla sin el arreglo: pico 7 de 6).

> **TMDB, panel renovado y rondas de reintento (2026-12-03)** — **Simulado**:
> - **TMDB en el coordinador** (`crates/coordinator/src/tmdb.rs`): clave v3 o
>   token v4 guardados como `Secret` desde Ajustes; título, año, sinopsis corta,
>   portada (`image.tmdb.org`, w342) y nombre de episodio. Caché en SQLite
>   (`tmdb_meta`, `tmdb_episode`; migración 6), una petición por id, ritmo
>   mínimo entre peticiones, reintentos ante 5xx/red y respeto de
>   `Retry-After` en 429; los fallos esperan con back-off y los «no
>   encontrado» 7 días. Se rellena en segundo plano (también lo ya importado).
>   Sin clave todo sigue funcionando sólo con el id. Pruebas contra un TMDB
>   falso (`crates/coordinator/tests/tmdb.rs`): sin clave no hay peticiones,
>   clave mala detiene la ronda, una petición por id, 500/429/404, portadas
>   inválidas descartadas y la clave nunca aparece en respuestas.
>   **Sin probar contra el TMDB real** (no hay clave en el entorno).
> - **Panel**: Inicio con 4 cifras (en cola, subiendo, publicados hoy,
>   colaboradores conectados) y actividad con portadas; Catálogo en tarjetas
>   con portada, series agrupadas por temporada y panel de detalle; Trabajos
>   con estados en lenguaje claro, portada y título, y barra de acciones al
>   seleccionar; Colaboradores como personas con su trabajo actual; Ajustes
>   agrupados; tema claro/oscuro con tokens `@theme`. Revisado en el navegador
>   integrado contra un coordinador local con datos de ejemplo.
> - **Rondas de reintento**: un enlace que falla ya no bloquea la cola; tras
>   agotar sus intentos queda marcado y, cuando no queda nada pendiente, se le
>   da otra ronda (máx. 3, separadas ≥ 30 min; migración 7, columna `rounds`).
>   `next_job` sólo sirve los reintentos cuando no quedan pendientes nuevos.
>   Pendiente: bajar los reintentos internos del worker
>   (`crates/worker/src/runner.rs`).

> **Validado real: AllDebrid → Vipernews → NZB (2026-12-03)** — CLI con `REBORN_HOME`
> aislado, cuenta de 40 conexiones al 75 % (30), grupo `alt.binaries.test`, archivo
> *Big Buck Bunny* (CC-BY, 276,13 MB) por un enlace de AllDebrid. `reborn check` confirmó
> autenticación y permiso de publicar. Subida a ~40 MB/s, 386 segmentos, 0 reintentos.
> `reborn download` reconstruyó el archivo desde Vipernews con el mismo SHA-256
> (`ae510058…7658`). El número de conexiones abiertas **no se midió desde fuera** (la
> subida duró ~7 s y el muestreo con `lsof` no las captó); el tope de 30 lo garantiza el
> código y sus tests.
>
> **Validado real en modo colaborar con la `.app` nueva (2026-12-03)**: alta de 3 pasos
> (AllDebrid → Vipernews 40 × 75 % → token de uploader) contra el coordinador desplegado,
> con la cola vaciada y sólo *Big Buck Bunny* importado. El worker arrancó solo, cogió el
> trabajo y publicó los 386 segmentos. Conexiones a Vipernews medidas desde fuera con
> `lsof` cada 0,5 s: subida escalonada 1 → 11 → 17 → 22 → 28 → 30 y **máximo 30**, nunca
> más. El NZB generado (identificadores nuevos) reconstruye el archivo con el mismo
> SHA-256 (`ae510058…7658`).
>
> **Puesta a punto para colaborar (2026-12-03)** — **Simulado** (mocks) salvo que se indique:
> - **Tope de conexiones estricto**: las reconexiones de descarga (`ConnPool::reconnect`,
>   `body_with_retries`) cierran la sesión vieja antes de abrir la nueva; con varios
>   trabajos a la vez el tope se reparte entre ellos.
> - **% de conexiones por cuenta** (`usage_percent`, 75 % por defecto, configurable en la
>   app y con `--usage-percent` en la CLI): 40 conexiones al 75 % → 30. Configs antiguas = 100 %.
> - **"Too many connections"** (400/481/482/502 con ese texto) ya no para el worker como si
>   fueran credenciales malas: espera y reintenta; si otras conexiones siguen publicando,
>   la que no cabe espera sin gastar intentos (test e2e con servidor limitado a 2).
> - Escritura del artículo con timeout por trozo (64 KiB) en vez de 60 s para todo: una
>   subida lenta ya no se confunde con una conexión muerta. Rechazos por duplicado con backoff.
> - Cabecera `Date:` (RFC 5536) en cada artículo. Arranque escalonado de las conexiones (100 ms).
> - **Reanudar un NZB sin releer desde 0**: `open(offset)` empieza en el segmento que contiene
>   el desplazamiento (comprobado con su offset yEnc). Errores de protocolo/códigos inesperados
>   ya no se reintentan como temporales. Artículo ausente a mitad de archivo = fallo permanente
>   sin reabrir (regresión 0.1.7: 26 relecturas en 8 min).
> - **Origen y destino separados**: `source` (AllDebrid | Usenet) y `source_usenet_profile`;
>   si origen y destino son la misma cuenta comparten conexiones (D35), si no, cada una usa
>   su tope. El worker anuncia al coordinador qué puede descargar (`supports_hoster_source`,
>   por defecto `true` para workers antiguos) y el coordinador no le da lo que no puede hacer.
> - **App de escritorio sólo para colaborar**: alta en 3 pasos (origen, destino, token de
>   uploader), pantalla única con estado + Pausar/Reanudar + velocidades + red, ajustes en
>   panel lateral, errores en lenguaje claro con botón para corregirlos, arranque automático
>   del worker y Pausar/Reanudar en la bandeja. Eliminados el modo independiente y las
>   pestañas Transferencias/NZB/Colaborar. Revisada en navegador con IPC simulado (claro/oscuro/estrecho);
>   **sin probar en la `.app` compilada**.

> **Ajustes, horario, topes y ranking (app del colaborador, 2026-12-04)** — **Simulado**
> (revisado en navegador con IPC simulado; sin probar con servicios reales):
> - Ajustes: Origen explica que solo cuenta la opción marcada; Destino muestra su tarjeta
>   Usenet fija; aviso con botón «Usar AllDebrid» si hay clave de AllDebrid guardada pero el
>   origen es Usenet; la clave de AllDebrid solo se guarda con AllDebrid marcado.
> - Sección «Horario y límites»: franjas horarias (pueden cruzar medianoche), días, máximo de
>   subida al día (`daily_upload_limit`) y tope total `stop_after_upload` (nuevo en el motor:
>   contador `uploaded_since_reset` en `usage.json` que no se reinicia a medianoche; estado
>   `upload_cap_reached`, que se anuncia al coordinador como `quota_reached`; se reanuda con
>   `reset_upload_cap` o subiendo el tope). Zona horaria del navegador si no hay otra
>   (en Docker el sistema suele ir en UTC). Los descansos siguen sin UI (solo `worker.json`).
>   El control va en el tick de 15 s del supervisor: un tope puede pasarse unos MB.
> - Inicio: motivo y hora de vuelta (fuera de horario, límite diario, descanso, tope total
>   con «Reiniciar y seguir»).
> - Ranking paginado en el cliente (10 por página sobre el top 50 que manda el coordinador,
>   «Ir a mi posición» y tu fila fija al final si estás por debajo del 50).
> - Todo aplica igual en `reborn web` (mismo frontend embebido y mismos comandos).

> **Renombrador multimedia (pestaña de la app de escritorio, 2026-12-03)** — **Simulado**:
> renombrado local de películas y series que reproduce tinyMediaManager 3.1.18 con los
> ajustes de la versión «Palantir» (plantillas de `movies.json`/`tvShows.json`, prefijos de
> título, extensiones, `:` → `-` en películas, carpeta «Specials», idiomas ISO 639-2/T).
> Independiente de subidas, descargas, coordinador, Usenet, Telegram, AllDebrid, PAR2 y NZB.
> - Código en `apps/desktop/src-tauri/src/media_renamer/` (motor JMTE, parser de nombres y
>   episodios, puntuación de coincidencias y reglas de elección automática de tmm, TMDB v3,
>   TheTVDB v4 o TMDB TV si no hay clave de TheTVDB, MediaInfo) y `src/pages/MediaRenamer.tsx`.
> - MediaInfo: `<nombre>-mediainfo.xml`, `libmediainfo` cargada en tiempo de ejecución si está
>   instalada (`REBORN_MEDIAINFO_LIB`, junto al ejecutable o Homebrew) o, si no, lectura propia
>   de cabeceras MKV/MP4 marcada como aproximada. No se usa Java ni tmm.
> - Claves de TMDB/TheTVDB en el llavero (`media_renamer.*`), de sólo escritura desde la UI;
>   ninguna clave en el código. Peticiones con `net_guard` (STRICT).
> - Renombrado que nunca sobrescribe (`renamex_np(RENAME_EXCL)` / `renameat2(RENAME_NOREPLACE)` /
>   `MoveFileExW` sin reemplazo), detección de conflictos y duplicados antes de renombrar,
>   reversión por elemento si falla a mitad y «Deshacer último».
> - Pruebas: 48 (+1 manual con vídeo real) en `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml`, incluidas
>   las de extremo a extremo contra `reborn_testkit::metadata_mock` (TMDB/TheTVDB simulados:
>   paginación, 429, token caducado, IMDb, episodios es→en, escaneo → identificación →
>   elección manual → renombrado). UI revisada en navegador con IPC simulado.
> - Binarios del RAR de Palantir comprobados sin ejecutarlos: los 90 archivos presentes coinciden
>   con los SHA-256 de `digest2.txt` de getdown; las 2287 entradas de `tmm.jar` llevan la fecha del
>   build oficial (2023-02-12) y los literales de las clases de renombrado y análisis coinciden con
>   la fuente de 3.1.18. `MediaInfo.dll` (sólo Windows) es la 22.12 oficial. La personalización de
>   Palantir está sólo en `data/` (`tmm.json`, `movies.json`, `tvShows.json`), que es lo portado.
> - Desviaciones documentadas en el código: no se apilan carpetas (`CD1/`, `CD2/`), los `.nfo`
>   no se tocan (Palantir los borraría) y el modo «una película por carpeta» exige año en la carpeta.
> - `libmediainfo` 22.12 oficial incluida en la app (`scripts/fetch-mediainfo.sh`, SHA-256 fijado):
>   la de Windows y la de macOS son idénticas byte a byte a las de Palantir; Linux usa la
>   compilación autocontenida de MediaArea (sólo depende de libc/libstdc++/zlib). Probada en local
>   cargándola desde Rust (versión 22.12) con un MKV real HEVC + E-AC-3/AC-3: mismos datos que el
>   lector propio.
> - **Sin validar con servicios reales** (sin claves de TMDB/TheTVDB).

## Resumen por fase

| Fase | Estado |
|---|---|
| 1. Investigación técnica | Hecha → `docs/research.md` |
| 2. PoC del motor | **Simulado**: streaming → yEnc → NNTP → NZB → reconstrucción con SHA-256 idéntico; memoria acotada hasta 100 GB |
| 3. Proveedores | AllDebrid **Simulado**; NNTP+TLS **Simulado**; llavero del SO **Implementado** (no probado con el llavero real para no tocar el del usuario); checkpoints **Simulado** |
| 4. Motor completo | concurrencia, backpressure, pausa/reanudación, limitadores en caliente, nombres aleatorios, descansos/cuotas/horarios **Simulado** |
| 5. Coordinador | cola, leases, heartbeats, reaper, deduplicación, catálogo, NZB, auth **Simulado** (incluida concurrencia de 50 workers) |
| 6. Búsqueda | catálogo interno + Newznab **Simulado**; validación real **Bloqueado** (sin indexador, no bloquea el MVP) |
| 7. Escritorio (Tauri) | **Implementado**: asistente, inicio, transferencias, NZB, colaborar, ajustes, bandeja, es/en; UI verificada en navegador con IPC simulado; `.app` de macOS compilado y arrancado |
| 8. Panel admin | **Implementado** y verificado en navegador contra el coordinador real local (login, importación, tokens, móvil) |
| 9. Seguridad/distribución | gitleaks (hook + CI), cargo-deny OK, workflows de CI **Implementado**; imágenes Docker coordinador/worker **construidas** y coordinador **probado con compose** (healthy, no root, sólo lectura, panel embebido, ~4 MB RAM); DMG local falló por permisos de automatización de Finder (CI lo genera) |
| Compatibilidad NZB | **Probado con clientes reales** (SABnzbd 5.1.3, NZBGet 26.3) contra NNTP simulado: SHA-256 idéntico en todos los casos; limitación documentada de NZBGet con varios archivos del mismo tipo y nombres aleatorios (docs/compatibility.md) |
| 10. Validación final | **Bloqueado**: requiere credenciales reales y autorización de publicación |

## Pruebas y resultados

- `cargo test --workspace`: **139 pruebas, 0 fallos** (+1 de memoria manual).
  E2E del motor repetidas 5 veces y del modo coordinado 4 veces sin fallos.
- `cargo clippy --workspace --all-targets -- -D warnings`: limpio.
- Remitente y Message-ID aleatorios por trabajo (D32): pruebas de formato y
  unicidad, persistencia en reanudación, actualización de bases de checkpoint
  anteriores y E2E que comprueba el `From:` de cada artículo publicado.
- `cargo deny check`: advisories, bans, licenses, sources OK (tras sustituir
  `chrono`/`chrono-tz`, marcados sin mantenimiento, por `jiff`).
- Memoria (release, macOS arm64): 1 / 10 / 100 GB, heap vivo pico 28 / 35 /
  84 MB (42 MB del índice del mock), ~570–608 MB/s, SHA-256 y CRC32 de cada
  segmento verificados.
- Frontends: `tsc --noEmit` y `vite build` OK (admin y escritorio).
- Cola de NZB externos en **Catálogo → Cola de NZB externos**. Acepta lotes
  generados por `scripts/external-nzb-batches.py`, recupera el XML de NZBIndex,
  lo guarda en el catálogo con las asociaciones TMDB y envía el adjunto al
  Telegram configurado. Registra el identificador de mensaje. La cola persiste
  en SQLite y deja para revisión los envíos sin confirmación. **Simulado**
  (reanudación, deduplicación, entrega del adjunto y registro del recibo).
  **Validado real** en `reborn-vps` el 2026-11-30 con *La Odisea*
  (TMDB 1368337). El SHA-256 del NZB del catálogo coincide con el de NZBIndex
  y Telegram confirmó el adjunto con el mensaje 18. El piloto procesó un
  único elemento y no transfirió vídeo.
  Nombre del adjunto y resumen de Telegram enriquecidos a partir del
  asunto de la publicación y los metadatos del NZB. Incluyen el nombre
  publicado, el tamaño anunciado, la fecha, los datos TMDB y el SHA-256
  del adjunto. **Simulado** (adjunto multipart y descarte de NZB que solo
  contienen archivos `.bin`).
  **Validado real** en el Mac el 2026-11-30. La cola contiene las 189.524
  referencias de los 948 lotes. Telegram confirmó el reenvío de *La Odisea*
  con el mensaje 19. El panel muestra los totales por estado y se comprobó
  el reenvío de dos NZB cuya codificación se reparó conservando los mismos
  identificadores y números de segmento.
  La descarga de dos NZB en paralelo funciona de forma independiente del
  envío secuencial a Telegram. El grupo utiliza un intervalo de 3,1 s y
  los reintentos por límite de envíos quedan persistidos en SQLite.
  El búfer admite hasta 120 NZB sin enviar y reserva 5 GiB libres en Unix
  antes de iniciar más descargas. **Validado real** en el Mac el 2026-11-30
  con el mismo catálogo, las mismas 189.524 referencias y los 148 recibos
  previos conservados tras actualizar el coordinador.
  Los enlaces de NZBIndex pueden importarse en la cola normal de workers
  con `reborn-coordinator import-nzb-worker-links`. Los workers compatibles
  reconstruyen los artículos por NNTP en streaming y generan un NZB nuevo
  con nombres aleatorios. **Simulado** con NNTP local, incluida la lectura
  desde un desplazamiento y la comprobación de SHA-256 tras republicar.
  **Validado real** en el Mac el 2026-11-30 para el alta de los 189.524
  enlaces. La cola de workers queda en pausa y la importación automática
  de NZB desactivada. **Pendiente** la publicación en Usenet real.
  Piloto real del worker actualizado el 2026-12-01 con *Amores circulares*
  (TMDB 954323). **Bloqueado** porque Usenet.Farm devolvió NNTP 430 para
  el primer segmento en dos intentos. NZBIndex y Binsearch apuntaron a
  la misma publicación. No se inició ningún envío NNTP y la cola sigue
  en pausa.
  Piloto alternativo el 2026-12-01 con *Bateadores 1x25*. **Validado real**
  en Usenet.Farm usando su servidor IPv4. Se reconstruyeron los 399
  segmentos del original, se publicaron 556 segmentos con identificadores
  nuevos y el nombre aleatorio `iqb6wp6ch7ioqqaddjayytrtve.avi`, y el
  segundo archivo reconstruido dio el mismo SHA-256. La publicación se
  reanudó desde el progreso persistido tras una parada, sin reinicios de
  archivo ni segmentos huérfanos. El NZB quedó verificado en el catálogo
  y los 189.523 trabajos restantes siguen en pausa.
- gitleaks: sin hallazgos en el historial.
- Tamaño anunciado por AllDebrid distinto del real (error visto en un worker
  real: `size is 5210277942, expected 42`): en la recuperación por
  `SourceChanged`, el worker usa el tamaño que da el servidor de descarga para
  los archivos no terminados. **Simulado** (mock que anuncia 42 bytes); sin
  validar contra el caso real ni conocer aún por qué AllDebrid anunció 42.
- Nombre de archivo de relleno de AllDebrid (visto en real: `link/infos`
  devolvió "alldebrid.com for a fast premium link generator" para un `.mkv`
  de 1fichier): el resolver busca el nombre real en `link/unlock`, luego en
  `Content-Disposition` y luego en la URL de descarga. **Simulado** (mock). En
  real (2026-11-30) el mismo enlace dio el nombre correcto por las tres vías
  (`reborn probe` muestra ahora las tres), así que el relleno es puntual y no
  se ha podido reproducir.
- Falso `LINK_DOWN` de AllDebrid (reportado por usuarios, 2026-12-04:
  `link/infos` dice `LINK_DOWN` pero `link/unlock` sí desbloquea el enlace):
  el resolver ya no da el enlace por muerto solo por `link/infos`; lo confirma
  con `link/unlock` y, si desbloquea, usa su nombre y tamaño. **Simulado**
  (mock); pendiente de validar con un enlace real afectado.
- API pública Newznab en el coordinador (`GET /api`, sin clave, 120
  peticiones por minuto e IP): búsqueda por TMDB, temporada y episodio,
  por título y descarga del NZB; ver `docs/protocol.md`. **Simulado**
  (prueba HTTP de extremo a extremo con catálogo de prueba); pendiente de
  validar con Prowlarr/Sonarr y addons reales.
- Estado y versión de los workers en el panel: pedir trabajo marca al worker
  disponible y cada petición registra la versión de su `User-Agent`.
  **Validado real** (VPS, 2026-12-04): `slc13` pasó a 0.1.11 y salió de
  "pausado" al desplegar.
- Panel del worker (Inicio): velocidad total, conexiones NNTP abiertas,
  cola y colaboradores activos de la red, estado de la conexión con el
  coordinador, último error en lenguaje claro, cuota diaria, caducidad del
  premium de AllDebrid y aviso de versión nueva. Coordinador: endpoint
  `GET /api/v1/worker/overview` (solo cifras agregadas) y respaldo de cada NZB
  en un grupo de Telegram configurable desde el panel. **Simulado** (falso
  servidor de Telegram, coordinador y worker de prueba) y UI revisada en el
  navegador con IPC simulado; sin probar con Telegram real ni en la app
  compilada.
- Borrado de entradas del catálogo desde el panel del coordinador
  (`DELETE /api/v1/admin/catalog/{id}`): si era el último archivo de su NZB,
  borra también el NZB y deja el trabajo como fallido para reintentarlo. El
  mensaje de Telegram ya no repite nombre y tamaño cuando hay un solo archivo.
  Borrado de trabajos que no están en curso (`DELETE /api/v1/admin/jobs/{id}`):
  lo publicado sigue en el catálogo y el enlace se puede volver a importar.
- Cada enlace se importa como película (`tmdb,enlace,prioridad,calidad,audio`)
  o episodio (`tmdb,temporada,episodio,enlace,prioridad,calidad,audio`); todos
  los campos son obligatorios y las líneas incompletas se rechazan indicando
  línea y motivo. El catálogo hereda esos datos; se pueden editar (validados)
  en Trabajos y Catálogo, con pestañas Películas / Series. **Simulado**
  (pruebas de store/API y panel revisado en local).
- Trabajos: paginación con total y tamaño de página; acciones masivas
  (eliminar, cancelar, reintentar, prioridad) sobre los seleccionados o sobre
  todos los que coinciden con el filtro (los que no aplican se saltan).
- Prioridad por contenido (TMDB; en series + temporada y episodio): lo nuevo
  se reparte antes que lo repetido (ya en el catálogo o subiéndose/subido por
  otro trabajo); los repetidos se importan igual, se marcan «Repetido» y se
  suben al final. **Simulado** (pruebas y panel en local).
- Importación de archivos de cualquier tamaño: el panel los envía por partes
  de ~2 MB con progreso; se aceptan comillas tipográficas y se avisa si la
  línea es del otro tipo. Índices para paginar y reparto por estado: con
  ~600 000 trabajos en local, importar 36 MB ≈ 13 s, cada página 20–100 ms,
  elegir el siguiente trabajo < 1 ms y eliminar todos ≈ 4 s. **Simulado**
  (medido en local, compilación release); sin desplegar.
  **Simulado** (pruebas de API); sin probar en el despliegue real.
- Revisión de seguridad independiente: 0 críticos/altos; 6 defectos medios/bajos corregidos con pruebas (ver docs/security.md).

- **NZB comprimidos en el coordinador** (D33): `nzb/{id}.nzb.zst` con zstd -3,
  ~4,2× más pequeños (estudio en `docs/nzb-compression.md`). La descarga
  devuelve XML normal y los `{id}.nzb` antiguos siguen funcionando.

## Interfaz web del worker

- **Implementado**. `reborn web` sirve el frontend que comparte con Tauri y
  ejecuta el worker coordinado en el mismo proceso. Usa loopback por defecto,
  contraseña obligatoria fuera de loopback y sesiones con CSRF. En un
  sistema sin llavero, usa las credenciales configuradas con `REBORN_*_FILE`.
- **Simulado**. Pruebas de API con AllDebrid, NNTP y un coordinador local con
  datos sintéticos. En el navegador se comprobó el login, se completó el
  asistente y se transfirió un archivo sintético de 2,5 MB. Se comprobó el
  progreso, el total subido y el cierre de sesión.
- **Pendiente**. Validación con cuentas y coordinador reales, detrás de un
  proxy TLS y en la imagen Docker del worker.

## Bloqueos (requieren al usuario)

1. **Cuenta Usenet con permiso de publicación** + autorización expresa para una
   publicación real de prueba en un grupo autorizado.
2. **API key de AllDebrid** + enlace a contenido propio/autorizado.
3. Indexador Newznab (opcional; el usuario no tiene).
4. Certificados de firma (Apple Developer ID / Authenticode) para evitar
   avisos de Gatekeeper/SmartScreen.

## Despliegue

- Repositorio público en GitHub (2026-11-29).
- **Coordinador de producción en la VPS** (`reborn-vps`): binario
  `/usr/local/bin/reborn-coordinator` con el servicio systemd `reborn-coordinator`,
  datos en `/hdd/reborn` y Caddy delante (procedimiento en docs/deployment.md,
  «Sin Docker»). Ya no está en Dokploy; la primera prueba allí (2026-11-29, con
  `deploy/compose.dokploy.yaml`) dio `/healthz`, panel y login correctos.

- **Nombres siempre aleatorios** (D29): eliminada la opción de publicar con el
  nombre original en la app, la CLI y la configuración. Pruebas: el motor por
  defecto no deja el nombre en cabeceras ni NZB; una configuración antigua con
  `"naming": "original"` carga y se ignora.
- **Comunidad en el Inicio** (D31): apodo, colaboradores conectados, velocidad
  de toda la red, ranking y progreso del catálogo. Pruebas: unitarias del
  coordinador (agrupación por apodo, anónimos, velocidad entre heartbeats,
  títulos, ranking con el propio puesto, interruptor), HTTP (perfil, caché,
  interruptor) y extremo a extremo con un worker real contra NNTP simulado.
  Carga medida: 300 000 trabajos y 300 equipos → cálculo ~60 ms, 200
  peticiones simultáneas en 1 s, 13 MB de RAM.

- **Generación PAR 2.0 en streaming** (D37): implementada en `crates/par2`
  (0 dependencias externas, 0 disco, SIMD `AVX2`/`SSSE3`/`NEON` + pool por
  núcleo, activada por defecto al 5 % con techo de 128 MiB/archivo) e integrada
  en motor, checkpoint SQLite (`par2_sets`), worker, CLI (`--par2`,
  `--par2-max-ram`) y coordinador (`accepts_par2_companions`). Validado con
  `par2cmdline` 0.8.1 real (verificación y reparación de archivos MKV con
  *slices* destruidos), pruebas E2E/coordinadas contra NNTP simulado y
  compilación cruzada `x86_64-pc-windows-msvc`. Pendiente: validación con
  publicación real en Usenet y ejecución nativa en Windows/x86_64.

- **Verificación distribuida de réplicas en Omicron** (D40, 2026-12-04) —
  **Simulado**.
  - La migración 10 encola los NZB existentes para comprobarlos en Omicron.
    Mantiene las cuentas opcionales del coordinador para el respaldo. Los
    workers con acceso a Omicron reciben tareas con hasta 20 000 segmentos
    comprimidos con zstd. El planificador reduce el tamaño a 5 000 segmentos
    por conexión disponible, con un máximo de cuatro y un lease de 150 s.
  - `STAT` comprueba cada segmento. Una muestra de hasta 16 `BODY` comprueba
    CRC32, tamaño y parte yEnc. Si hay un segundo worker disponible, comprueba
    esa muestra y algunos segmentos al azar. Un tercero resuelve las
    discrepancias. Sin veredicto de desempate, los segmentos en disputa se
    consideran pendientes de confirmar. Se conserva el historial por worker,
    tarea e índices comprobados.
  - El primer pase se programa a +1 h. Se reintentan los segmentos que
    fallaron a +3 h, +6 h, +12 h y +24 h desde la publicación. Un fallo
    confirmado al final de la ventana marca el NZB `unavailable` y reencola
    su trabajo con un checkpoint nuevo. El mantenimiento toma 32 segmentos
    diarios por NZB verificado y admite hasta 600 muestras por hora en toda
    la red.
  - Newznab aplica el mismo filtro a búsquedas y descargas. Con un comprobador
    de Omicron visto en las últimas 24 h, sirve sólo NZB `verified`. Sin
    comprobadores recientes, también sirve NZB `complete`. El panel muestra
    el estado de cada NZB, segmentos presentes, workers, hora de comprobación,
    tareas en cola y spools detectados.
  - **Rendimiento simulado**, medido en el PC de pruebas en modo
    `release` (`cargo test --release -p reborn-coordinator benchmark_replica
    -- --ignored --nocapture`). Un worker con cuatro conexiones a
    `MockNntp` completó **118,06 tareas/min** de 20 000 segmentos
    (**39 353 STAT/s**), con muestras `BODY` incluidas. Una asignación
    con Message-ID aleatorios ocupó **887 936 bytes** en el JSON de
    transporte, de los que **665 822 bytes** corresponden al bloque zstd
    antes de codificarlo en base64url.
  - Con **10 000 NZB** en SQLite en memoria, seleccionar 16 planes
    vencidos costó **31,9 µs**. Seleccionar e instalar un plan de prueba
    costó **106 µs**. Asignar, codificar y liberar una tarea corta
    costó **91,7 µs**. Estas cifras excluyen la lectura de NZB y la red.
  - **Pendiente** la validación del flujo distribuido completo con
    proveedores reales.

## Rendimiento de subida compartida

- **Implementado** el reparto de conexiones. Workers con la misma
  cuenta y un identificador común reciben cupos del coordinador. La reducción
  se aplica entre trabajos y exige drenar el pool antes de ceder conexiones.
  Una petición anterior no puede liberar una reserva más reciente de la misma
  sesión. Si se pierde la reserva, cancelar un `POST` en curso cierra su socket
  y el siguiente intento comprueba el Message-ID con `STAT`.
- **Simulado** con el coordinador local y `MockNntp`. El worker respetó su cupo,
  una liberación tardía conservó la reserva nueva y el reintento de un `POST`
  interrumpido reutilizó el artículo que el servidor ya había aceptado. Una
  renovación rechazada en mitad de la subida devolvió la asignación a la cola
  sin consumir un intento.
- **Medición real de referencia** del flujo existente en PC y Oracle. El
  2026-12-05 sobre las 19:05 CET, con los cupos estáticos de
  26 y 14 conexiones, respectivamente, midieron 45,8 y 37,0 MB/s de subida
  en ventanas simultáneas de 54 y 58 s aproximadamente. RTT mediano NNTP de
  50,6 ms en el PC y 28,9 ms en Oracle. Las ventanas son más cortas que
  las de la prueba comparativa descrita en la guía.
- **Pendiente** comparar el rendimiento del reparto dinámico con la misma
  carga y validar la recuperación ante cortes en producción. La
  [guía de medición y ajuste TCP](network-tuning.md) describe la prueba.

## Pendiente (sin bloqueo)

- Verificación completa de coincidencias descargando en streaming desde la UI
  del coordinador (hoy: la confirmación exige un SHA-256 verificado manualmente).
- Actualizaciones automáticas firmadas (estructura de Tauri preparada,
  `createUpdaterArtifacts: false` hasta tener claves de firma).
- Modo coordinado con más de una transferencia simultánea (el modo
  independiente ya respeta `max_concurrent_jobs`, 1 por defecto; el bucle
  coordinado procesa un trabajo cada vez).
- Renombrador multimedia: validar con claves reales de TMDB/TheTVDB y con las
  instalaciones de la release (macOS, Windows y Linux) que la `libmediainfo` incluida carga.
