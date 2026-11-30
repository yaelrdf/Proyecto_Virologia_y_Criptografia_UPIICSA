# Backlog — Nodo EQ08

Backlog del producto derivado de las 9 fases de [`docs/plan/Plan_Implementacion_EQ08.md`](../plan/Plan_Implementacion_EQ08.md) §6. Cada fase es una **épica** y cada criterio o entregable es una **historia** con su prueba de aceptación y la sección del [estándar v2.0](../estandar/Estandar_Comunicacion_v2.0.md) que cubre.

Estados: ⬜ Pendiente · 🟨 En curso · ✅ Hecha (verificada en Linux) · 🖐 Verificación manual pendiente (requiere Windows real, LAN real u otros equipos).

## E1 — Base multiplataforma

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H1.1 | Solución `CentroCiber.slnx` con 6 proyectos `src/`, pruebas y herramientas; `Directory.Build.props`, CPM, `.editorconfig`, `dotnet-ef` local | `dotnet build -warnaserror` sin advertencias | — | ✅ |
| H1.2 | `.gitignore` ampliado (PFX, BD, datos, secretos) | `git check-ignore` sobre `x.pfx`, `a.db`, `data/` | §7, §13.3 | ✅ |
| H1.3 | Constantes del protocolo y diccionario 4.1 centralizados | Prueba de catálogo: 21 algoritmos, códigos y equipos | §3, §4.1, Anexo C | ✅ |
| H1.4 | EF Core + SQLite con migración inicial y semilla de 38 registros | Prueba que cuenta ≥ 30 registros tras migrar | — | ✅ |
| H1.5 | Configuración `appsettings.json` + variables `CC_` | Prueba de enlace de opciones con variable de entorno | §5.1 | ✅ |
| H1.6 | Host responde `GET /api/status` en 5008 | Prueba `WebApplicationFactory` | §10.3 | ✅ |
| H1.7 | CI Ubuntu/Windows y publicación autocontenida `win-x64`/`linux-x64` | Workflow `ci.yml`; `dotnet publish` local para ambos RID | — | ✅ |

## E2 — Identidad y primitivas

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H2.1 | Generar/cargar PFX con `CC_PFX_PASSWORD`; certificado RSA-2048 según §7 | Pruebas de sujeto, vigencia, serie, usos y huella | §7 | ✅ |
| H2.2 | Firma RSA-PSS-SHA256 (sal 32) | Firma/verificación y rechazo de alteración | §8.2 | ✅ |
| H2.3 | Sobre híbrido `CC-ENV-1` | Ida y vuelta, destinatario incorrecto, AAD alterado | §8.3 | ✅ |
| H2.4 | Hash canónico de `publicParameters` y cadena de firma | Ejemplo del §8.5 y del §8.4 | §8.4, §8.5 | ✅ |
| H2.5 | Interoperabilidad con Python `cryptography` en ambos sentidos | `pytest tests/interop` invocado desde `dotnet test` | §8, §16.2 | ✅ |

## E3 — Algoritmos propios

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H3.1 | `IAlgorithmProvider` + `HASHSHA` (SHA-256/512) local | Vectores NIST FIPS 180-4 | §4.2, §4.3 | ✅ |
| H3.2 | `HMACSHA256` local con comparación en tiempo constante | Vectores RFC 4231 casos 1–7 | §4.2, §13.3 | ✅ |

## E4 — Paquetes v2.0

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H4.1 | Manifiesto y constructor `package`/`result` con nomenclatura | Nombre `EQ08_HASHSHA_..._XXXXXXXX.zip` y `RES_...` | §9.1, §9.2, §9.5 | ✅ |
| H4.2 | Contenido `multipart` (zip interno, `parts`) | Ida y vuelta + parte alterada → `E-HASH` | §9.4 | ✅ |
| H4.3 | Reenvío con re-firma | Conserva `datos.enc`, `producerNode`; nuevo `packetId` | §9.6 | ✅ |
| H4.4 | Las 14 validaciones de recepción en orden | Una prueba por código (incl. zip-slip, zip-bomb, 4 archivos, timestamp viejo, `packetId` repetido) | §13.1 | ✅ |

## E5 — API de proveedor

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H5.1 | `GET /api/status`, `/api/certificate`, `/api/algorithms` | Pruebas de API | §10.3, §10.4 | ✅ |
| H5.2 | Errores `problem+json` con el catálogo del Anexo B y encabezados `X-CC-*` | Prueba del catálogo de 29 códigos | §10.1, §14, Anexo B | ✅ |
| H5.3 | `POST /api/requests/receive` (bandeja) | `202` + `Pendiente`; errores de §13.1 por API | §10.5, §15 | ✅ |
| H5.4 | `POST /api/crypto/forward` e `inverse` con las 8 validaciones de §13.2 | `forward`/`inverse` de ambos algoritmos; cada código de §13.2 | §10.6, §13.2 | ✅ |
| H5.5 | Cola de trabajos (`202`, `jobs/{id}`, `/result`, retención 1 h) | Prueba con tope síncrono 0 s | §10.6, §10.7 | ✅ |
| H5.6 | HTTPS en 5108 con el certificado de identidad | Cliente con huella fijada | §5.2 | ✅ |
| H5.7 | Documento OpenAPI en `docs/api/openapi.json` | Prueba de que el archivo está al día | §10 | ✅ |
| H5.8 | Límite de 10 peticiones `/api/crypto/*` simultáneas → `E-BUSY` | Prueba del limitador | §13.3 | ✅ |

## E6 — Descubrimiento y directorio

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H6.1 | Anuncio UDP cada 30 s y oyente (ignora propios y ajenos de versión) | Prueba de serialización ≤ 1024 B y de filtro | §6.1 | ✅ |
| H6.2 | Escaneo /24 en 5001–5020 (500 ms, 64 en paralelo, ≥ 5 min automático) | Prueba con nodo en loopback | §6.2 | ✅ |
| H6.3 | Alta manual, TOFU y alerta de cambio de huella | Pruebas del directorio | §6.3, §6.4 | ✅ |
| H6.4 | Estado `offline` a los 90 s | Prueba con reloj simulado | §6.1 | ✅ |
| H6.5 | Dos instancias se descubren en loopback; scripts `run-two-nodes` | Prueba de integración con dos hosts | §6 | ✅ |
| H6.6 | Descubrimiento entre una laptop Windows y una Linux en LAN real (plan §6, fase 6) | Prueba manual del equipo | §6 | 🖐 |

## E7 — Cliente de delegación

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H7.1 | Selección del dueño y «no disponible» | Pruebas de selección (tabla 4.1, reservados) | §4.4, §11.6 | ✅ |
| H7.2 | `forward` delegado: petición firmada, sobre para el dueño | AESGCM contra `MockNode` | §10.6, §11.2 | ✅ |
| H7.3 | `inverse` delegado y apertura del `resultEnvelope` | AESGCM contra `MockNode` | §11.4 | ✅ |
| H7.4 | Manejo de `202` y consulta de `jobId`; errores `problem+json` | `MockNode` en modo asíncrono | §10.7 | ✅ |
| H7.5 | `keyRef` y reenvío a bandeja ajena | Reenvío a un segundo nodo | §9.6, §11.3, §12 | ✅ |
| H7.6 | `MockNode` (EQ01/AESGCM) en pruebas y como herramienta | `dotnet run --project tools/CentroCiber.MockNode` | §16 | ✅ |
| H7.7 | Delegar al menos un algoritmo real de cada equipo (plan §6, fase 7) | Prueba integrada; se anota en la matriz | §16.2 | 🖐 |

## E8 — Interfaz web

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H8.1 | Diseño base, identidad visual y barra de estado | Prueba bUnit de la barra | §2 | ✅ |
| H8.2 | Operar (ida) con formulario desde el perfil | Prueba bUnit del formulario dinámico | §10.4 | ✅ |
| H8.3 | Operar (vuelta) con validación paso a paso y veredicto | Recorrido con Playwright (Chromium, Linux) y prueba de host | §13.1, §11.4 | ✅ |
| H8.4 | Solicitudes (Aceptar/Rechazar, «Remitente no confirmado») | Prueba bUnit | §15 | ✅ |
| H8.5 | Consultas (filtro por origen, manifiesto, descarga, inverse, reenvío) | Recorrido con Playwright y prueba de reenvío | §15 | ✅ |
| H8.6 | Nodos (directorio, buscar, alta manual, TOFU, alerta) | Prueba bUnit de la alerta | §6.3 | ✅ |
| H8.7 | Ajustes | Prueba de host (página) y recorrido con Playwright | §7 | ✅ |
| H8.8 | Filtro solo-LAN para la interfaz | Prueba del middleware | Plan §5 | ✅ |
| H8.9 | Notificaciones en tiempo real | Prueba del concentrador de eventos | Plan §5 | ✅ |
| H8.10 | Recorrido Operar → bandeja → Aceptar → Consultas → inverse entre una laptop Windows y una Linux | Prueba manual del equipo (plan §6 fase 8) | §11 | 🖐 |

## E9 — Conformidad, vectores y documentación

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H9.1 | Vectores `vectores/EQ08/` completos | `verify_package.py` sobre cada zip | §16.1 | ✅ |
| H9.2 | Lista de conformidad §16.2 con evidencia | Documento | §16.2 | ✅ |
| H9.3 | Matriz de interoperabilidad inicial | `docs/interoperabilidad/Matriz.md` | §16.3 | ✅ |
| H9.4 | Scripts de firewall y publicación | Revisión de scripts | §5.1 | ✅ |
| H9.5 | Documentación completa en español | Enlaces desde el README | — | ✅ |
| H9.6 | Recorrido de punta a punta con dos nodos | Prueba de integración `EndToEndTests` (HASHSHA y HMACSHA256) | §11 | ✅ |
| H9.7 | Otro equipo valida nuestros vectores (plan §6, fase 9) | Constancia del otro equipo en la matriz | §16.1 | 🖐 |
| H9.8 | Una persona ajena instala el nodo con el manual en Windows y Linux (plan §6, fase 9) | Bitácora de instalación | — | 🖐 |

## E10 — Panel de pruebas y tolerancia (pruebas con otros equipos)

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H10.1 | Aceptar manifiestos que omiten campos anulables (caso real EQ01: `E-MANIFEST` por `requestId`, `parts`) | `PackageTests.Missing_nullable_fields_are_treated_as_null`, `TolerancePanelTests` (bandeja e `inverse`) | §9.5, ADR 0014 | ✅ |
| H10.2 | Registrar todo rechazo de la API y cada error al enviar o delegar, y mostrarlos en «Rechazos recientes» | `TolerancePanelTests.Rejections_are_recorded_for_diagnostics` | §14 | ✅ |
| H10.3 | Aceptación automática opcional de paquetes válidos | `TolerancePanelTests.Auto_accept_moves_valid_packages_to_consultas` | §15 | ✅ |
| H10.4 | Bandeja con vista previa segura de texto e imagen y botón Descifrar | bUnit `PreviewTests`, `UiHostTests.Inline_content_is_safe`, recorrido con Playwright | §15, §11.4 | ✅ |
| H10.5 | Página «Enviar a otro equipo» (crear y enviar, o enviar un .zip) | `UiHostTests`, recorrido con Playwright EQ08 → EQ09 | §11.3 | ✅ |
| H10.6 | Reenviar AESGCM/CHACHA20 conservando el `packetId` (AAD) para que el dueño pueda descifrar | `Forwarding_aad_bound_algorithm_keeps_packet_id`, `Forwarded_AESGCM_package_can_be_decrypted_by_third_party` | §4.2 vs §9.6, ADR 0015 | ✅ |
| H10.7 | Confirmar con EQ01 el envío de paquetes tolerantes y el descifrado de paquetes reenviados | Prueba integrada | — | 🖐 |

## E11 — Compatibilidad con RelayCryptoNode (EQ06) y release 1.1.0

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H11.1 | Comparar la API, el manifiesto, los sobres y los flujos de RelayCryptoNode con EQ08 (solo lectura, sin copiar código) | [`RelayCryptoNode.md`](../interoperabilidad/RelayCryptoNode.md) | §10, §9, §8 | ✅ |
| H11.2 | Exigir solo los campos firmados al recibir y completar los informativos | `PackageTests.Missing_informational_fields_are_defaulted_and_reported`, `Signed_fields_remain_required` | §9.5, ADR 0016 | ✅ |
| H11.3 | Abrir resultados con el sobre en `resultado.enc`, la etiqueta pegada o un AAD alternativo | `ResultEnvelopeOpenerTests`, `DelegationTests.Delegation_tolerates_owner_variants` | §8.3, ADR 0017 | ✅ |
| H11.4 | `supportedProtocolVersions`, `nodeVersion`, `notes` de los perfiles | `ProviderApiTests.Status_includes_algorithms_https_and_thumbprint`, `Foreign_status_and_profile_extensions_are_ignored` | §10.3, §10.4 | ✅ |
| H11.5 | `cover` en Enviar y vista previa de `datos.enc` cuando es imagen | Compilación y pruebas de host de las páginas | §10.6 | ✅ |
| H11.6 | Release 1.1.0: versión, CHANGELOG, workflow `release.yml` y tag `v1.1.0` | Ejecución del workflow en GitHub Actions | — | ✅ |
| H11.7 | Prueba real EQ08 ↔ EQ06 en la LAN | Matriz de interoperabilidad | §16.3 | 🖐 |

## E12 — Modos de seguridad y release 1.2.0

| ID | Historia | Prueba de aceptación | Estándar | Estado |
| --- | --- | --- | --- | --- |
| H12.1 | Ningún campo vacío o nulo provoca `500 E-INTERNAL` | `SecurityModeCryptoTests.Null_envelope_fields_give_protocol_error`, `SecurityModeApiTests.Empty_envelope_fields_never_500`, `Garbage_request_never_500`, `SecurityModeMatrixTests.Garbage_manifest_never_throws_unhandled` | §14 | ✅ |
| H12.2 | Modo de seguridad en Ajustes (Estricto, Tolerante, Demostración) que cambia sin reiniciar; insignia en la barra de estado | `SecurityModeApiTests.Switching_mode_at_runtime`, `Fresh_install_defaults_to_demo`, bUnit `Status_bar_shows_relaxed_mode_badge` | ADR 0018 | ✅ |
| H12.3 | Recepción relajada de paquetes (§13.1) según la matriz | `SecurityModeMatrixTests` (30 casos) | §13.1, ADR 0018 | ✅ |
| H12.4 | Peticiones `/api/crypto/*` relajadas: sin firma ni certificado, secretos no estándar o en claro, `inverse` en claro | `SecurityModeApiTests` | §13.2, ADR 0018 | ✅ |
| H12.5 | Delegar a dueños «descuidados» y abrir sus resultados | `DelegationModeTests.Round_trip_with_sloppy_owner` (12 casos) | §11, ADR 0018 | ✅ |
| H12.6 | Tiempos extendidos, reintentos, respaldo HTTP y puerto alterno | `SecurityModeCryptoTests.Timeout_profiles_only_grow`, `DelegationModeTests.Transient_busy_owner_is_retried_when_relaxed` | §5, §6, §10.7 | ✅ |
| H12.7 | Advertencias visibles en la Bandeja, Solicitudes, Operar, Consultas, la bitácora y `X-CC-Warnings` | bUnit `Inbox_warning_label_is_amber`, `Warning_list_renders_items_once`, `SecurityModeApiTests.Inbox_accepts_bare_package_when_relaxed`, recorrido con Playwright | §15 | ✅ |
| H12.8 | Demostración con todos los equipos en modo Demostración | Matriz de interoperabilidad | §16.3 | 🖐 |

## Verificación manual pendiente (🖐)

No se puede verificar en el entorno de desarrollo en la nube (Linux, sin Windows real, sin LAN real y sin los nodos de otros equipos). Las pruebas automáticas de Windows las corre la CI (`windows-latest`); las siguientes debe hacerlas el equipo:

- **H6.6**: descubrimiento por broadcast entre laptops Windows y Linux en el mismo router.
- **H7.7**: delegación real a cada equipo (EQ01–EQ07) y llenado de la [matriz](../interoperabilidad/Matriz.md).
- **H8.10**: recorrido completo de la interfaz entre una laptop Windows y una Linux.
- **H9.7**: otro equipo valida `vectores/EQ08/`.
- **H9.8**: una persona ajena instala el nodo con el [manual](../manuales/Manual_Instalacion_Configuracion.md).
- **H11.7**: prueba real con RelayCryptoNode (EQ06), según [RelayCryptoNode.md](../interoperabilidad/RelayCryptoNode.md) §3.
- **H12.8**: demostración con todos los equipos en modo Demostración, anotando en la [matriz](../interoperabilidad/Matriz.md) qué advertencias aparecen con cada uno; las variantes solo se probaron contra el `MockNode`.

## Pendientes e interpretaciones

Interpretaciones del estándar registradas como ADR en [`docs/arquitectura/decisiones/`](../arquitectura/decisiones/). Las marcadas **Propuesta** requieren aprobación del equipo y, de ser posible, del coordinador del estándar (§17).

| Tema | Decisión de EQ08 | ADR | Estado |
| --- | --- | --- | --- |
| Validaciones #13/#14 en `inverse` | Se aplican a la petición (`timestampUtc`, `requestId`), no al paquete embebido | [0005](../arquitectura/decisiones/0005-inverse-timestamp-replay.md) | Propuesta |
| Solicitante sin huella fijada | Se acepta y se registra como pendiente de confirmar (TOFU) | [0006](../arquitectura/decisiones/0006-unpinned-requester.md) | Propuesta |
| `publicParameters` de un `result` | `{}`, como en el Anexo A.2 | [0007](../arquitectura/decisiones/0007-result-public-parameters.md) | Propuesta |
| Campos anulables omitidos por otro nodo (`requestId`, `parts`, `keyRef`…) | Se tratan como `null`; EQ08 siempre los envía | [0014](../arquitectura/decisiones/0014-tolerant-nullable-fields.md) | Propuesta |
| Reenvío de AESGCM/CHACHA20 (AAD = `packetId`) | Se conserva el `packetId` al reenviar | [0015](../arquitectura/decisiones/0015-forward-keeps-aad-packetid.md) | Propuesta |
| `valid: false` | `200` con `verification`, nunca `E-VERIFY-FAILED` | [0008](../arquitectura/decisiones/0008-verify-failed.md) | Aceptada |
| Resultado de trabajo pedido por otro nodo / `targetNode` ajeno | `404 E-JOB-NOT-FOUND` / `400 E-REQUEST` | [0011](../arquitectura/decisiones/0011-job-result-access.md) | Propuesta |
| Variantes SHA-3 y HMAC-SHA512 | No se ofrecen; `E-PARAMS` | [0013](../arquitectura/decisiones/0013-hmac-variants.md) | Aceptada |

Pendientes que dependen de otros equipos (plan §7):

- [ ] Equipo 4 confirma `DIFFIEHELLMAN` y `CAESAR`.
- [ ] Cada equipo publica su perfil `/api/algorithms` y sus vectores `vectores/EQNN/`.
- [ ] Coordinador, repositorio compartido y fecha de congelamiento del estándar.
- [ ] Red de la prueba integrada (¿permite broadcast?).
- [ ] ¿Los 30 registros pueden ser semilla o deben venir de intercambios reales?
- [ ] Avisar a EQ01 que §9.5 pide enviar los campos nulos (`"requestId": null`, `"parts": null`) y proponer al coordinador aclarar §9.5 y la contradicción §4.2/§9.6 (ADR 0014 y 0015).
