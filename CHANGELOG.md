# Registro de cambios

Todos los cambios relevantes del nodo EQ08 se documentan aquí. El formato sigue [Keep a Changelog 1.1.0](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa [versionado semántico](https://semver.org/lang/es/).

## [Sin publicar]

## [1.2.2-thermal] — 2026-12-01

Segundo hotfix de la build «Thermal printer» (solo Windows).

### Corregido

- **Avance final configurable** (10 mm por omisión, de 0 a 40 mm en el panel 🖨) para que el ticket llegue a la cuchilla. Se imprime como filas en blanco, porque algunas YHK ignoran `ESC d`. Aplica también a la página de prueba.

## [1.2.1-thermal] — 2026-12-01

Hotfix de la build «Thermal printer» (solo Windows).

### Cambiado

- La impresora se conecta desde el **chip 🖨 de la barra de estado**, en cualquier página y antes de recibir paquetes. Ahí están también **Página de prueba** (ticket corto con nodo, fecha, IP, versión y huella), **Desconectar** y las opciones.
- La conexión **sigue activa** mientras la pestaña esté abierta. Si la impresora se apaga, se reintenta sola tres veces. Tras recargar, se recupera sin el selector si el navegador lo permite.
- En la Bandeja queda solo **«Imprimir ticket»**, habilitado al instante si la impresora ya está conectada. La vista previa no cambia.

## [1.2.0-thermal] — 2026-12-01

Release aislada **«Thermal printer»** (solo Windows), basada en la 1.2.0. No quita ninguna función.

### Agregado

- **Bandeja**: cuando el contenido (legible o descifrado) es **texto**, aparecen los botones auxiliares **«Conectar impresora»** e **«Imprimir ticket»** para una impresora térmica **YHK** de 58 mm por **Web Bluetooth**. La vista previa no cambia.
- Ticket compacto: `remitente → EQ08 · fecha UTC`, `algoritmo (nombre) · operación · archivo`, una línea y el texto. Sin márgenes, sin líneas en blanco repetidas, recortado a la altura exacta y con avance mínimo.
- Opciones (en el navegador): pausa entre bloques, tamaño de letra y girar 180°. La bitácora registra `inbox.printed` sin el contenido.
- Requisitos: Chrome o Edge en `http://localhost:5008` (o HTTPS). Protocolo basado en [joshmcarthur/yhk-mini-printer](https://github.com/joshmcarthur/yhk-mini-printer) (MIT): servicio BLE ISSC, `ESC @` + `GS v 0`, 384 puntos.

## [1.2.0] — 2026-11-30

### Modos de seguridad para la demostración con todos los equipos

Detalle en el [ADR 0018](docs/arquitectura/decisiones/0018-security-modes.md) y en [`docs/interoperabilidad/Modos.md`](docs/interoperabilidad/Modos.md).

#### Agregado

- **Ajustes → Seguridad y compatibilidad** con tres modos: **Estricto**, **Tolerante** y **Demostración** (el modo por omisión).
  - Se cambia sin reiniciar o con `CC_Node__SecurityMode`.
  - La barra de estado muestra el modo vigente.
- **Recepción relajada** (§13.1 y §13.2):
  - acepta huella, certificado, firma, ids o fecha vacíos u omitidos;
  - normaliza formatos alternos: mayúsculas, `snake_case`, Base64, otras fechas, «Equipo 5» → `EQ05`;
  - acepta sobres no estándar: OAEP-SHA1, sin AAD, etiqueta pegada.
  - **Solo en Demostración:** firmas, hashes o huellas incorrectos, duplicados, secretos en claro y resultados sin cifrar, todo como advertencia.
- **Advertencias visibles:**
  - en la Bandeja y Solicitudes, la etiqueta «⚠ Con advertencias (N)» y el detalle;
  - en Operar y Consultas, la lista de advertencias;
  - en la bitácora, el evento `api.warning`;
  - en la respuesta de la API, el encabezado `X-CC-Warnings`.
- **Conectividad en los modos relajados:**
  - tiempos extendidos (tope síncrono, espera de trabajos, HTTP, verificación, escaneo, fuera de línea y retención);
  - reintentos con espera (1 s, 3 s y 7 s, o `Retry-After`);
  - respaldo de HTTPS a HTTP y al puerto `5000+n`;
  - sondeo de nodos fuera de línea;
  - lectura tolerante de `/api/status`, `202`, `/api/jobs` y anuncios UDP.
- **Demostración:** se puede confirmar por IP un nodo sin certificado. EQ08 nunca le envía secretos.
- **`MockNode`:** `--no-cert`, `--no-signature`, `--lowercase-hashes`, `--bad-timestamp`, `--empty-thumbprint`, `--oaep-sha1`, `--plain-result`, `--fail-first N` y `--slow-ms X`.
- **Migración `AddSecurityModes`:** columnas `Settings.SecurityMode` y `Requests.WarningsJson`.

#### Corregido

- Un campo vacío o nulo en un sobre, certificado, firma o manifiesto ya no produce un `500 E-INTERNAL`: responde con su código `E-*`, **en todos los modos**.
- El nombre de archivo de un paquete con el hash vacío o un código con caracteres raros ya no provoca un error.

#### Seguridad

- Los límites de tamaño, zip-bomb y zip cifrado, la lectura del zip en memoria y los nombres de archivo locales (UUID) **no se relajan en ningún modo**.
- Lo que EQ08 envía sigue cumpliendo el estándar al pie de la letra.

## [1.1.0] — 2026-11-27

### Compatibilidad con RelayCryptoNode (EQ06)

Se revisó [RelayCryptoNode](https://github.com/Vidruck/RelayCryptoNode) solo como referencia (licencia propietaria; no se copió código). El detalle está en [`docs/interoperabilidad/RelayCryptoNode.md`](docs/interoperabilidad/RelayCryptoNode.md).

#### Agregado

- `GET /api/status` publica `supportedProtocolVersions` (`["2.0"]`) y `nodeVersion`; la barra de estado muestra la versión.
- Los perfiles ajenos pueden traer `notes`, y la interfaz las muestra.
- **Enviar** pide la imagen portadora (`cover`) cuando el perfil del dueño la exige (`LSBSTEGO`). La **Bandeja** previsualiza `datos.enc` cuando es una imagen.
- `MockNode`: opciones `--omit-nulls`, `--envelope-in-data` y `--append-tag` para imitar las variantes observadas en EQ01.
- Workflow `release.yml`: al subir un tag `vX.Y.Z`, o al ejecutarlo a mano, prueba en Ubuntu y Windows y crea la GitHub Release con las notas del CHANGELOG y `SHA256SUMS.txt`.
- Descargas de la Release:
  - **Windows**: `.zip` portable con el lanzador `Iniciar-Atalaya.cmd`, que pide la contraseña sin mostrarla y abre el navegador.
  - **Linux**: **AppImage** (`scripts/build-appimage.sh`), que guarda los datos en `~/.local/share/atalaya-eq08`. La CI la prueba antes de publicar.

#### Cambiado

- Al recibir, solo los campos de la cadena de firma son obligatorios; los informativos omitidos se completan y se informan en la Bandeja (ADR 0016).
- Los resultados se abren aunque traigan el sobre `CC-ENV-1` dentro de `resultado.enc`, la etiqueta GCM pegada o un AAD alternativo (`requestId`, `packetId` de origen) (ADR 0017).

### Panel de pruebas y tolerancia

#### Agregado

- Página **Enviar a otro equipo**: crea un paquete (local o delegado) y lo envía a la bandeja de un nodo confirmado, o envía un .zip existente. Muestra el historial de envíos y errores.
- Página **Bandeja**: lista de paquetes recibidos con visor, vista previa segura de texto e imagen (detectada por bytes; nunca HTML ni SVG), botón **Descifrar** (`inverse` local o delegado) y apertura de resultados dirigidos a este nodo.
- Aceptación automática opcional de paquetes válidos (Bandeja y Ajustes; columna `Settings.AutoAcceptInbox`).
- Diagnóstico: todo rechazo de la API (`api.rejected`) y cada error al enviar o delegar queda en la bitácora, y se muestra en «Rechazos recientes».

#### Corregido

- Los paquetes de nodos que omiten campos anulables (`requestId`, `parts`, `keyRef`, `verification`, `resultEnvelope`) ya no se rechazan con `E-MANIFEST` (ADR 0014). Era el caso real de EQ01.
- Al reenviar paquetes AESGCM/CHACHA20 se conserva el `packetId` (su AAD), para que el dueño pueda descifrarlos (ADR 0015).

## [1.0.0] — 2026-11-26

La Release `v1.0.0` se empaquetó con `scripts/package-release.sh` (artefactos `CentroCiber-EQ08-1.0.0-x86_64.AppImage` y `CentroCiber-EQ08-1.0.0-win-x64.zip`, con los lanzadores de `packaging/windows/` y `packaging/LEEME.txt`). Desde la 1.1.0 las Releases las arma `.github/workflows/release.yml` con `scripts/build-appimage.sh`. El script anterior se conserva como alternativa.

### Fase 9 — Conformidad, vectores y documentación

#### Agregado

- Vectores públicos `vectores/EQ08/` (§16.1) con llave marcada PRUEBA, generados con `tools/CentroCiber.VectorGen` y verificados por .NET (`VectorsTests`) y Python (`test_vectors.py`).
- Lista de conformidad §16.2 con evidencia, matriz de interoperabilidad inicial y guía para probar contra otros equipos.
- Scripts `firewall-linux.sh` (ufw), `firewall-windows.ps1` (`New-NetFirewallRule` / `netsh`), `publish.sh`/`.ps1` y `export-openapi.sh`.
- Documentación en español: README, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, Manual técnico, Manual de instalación y configuración, Manual de identidad (propuesta), Reporte general, API con ejemplos `curl`, diagrama ER, diccionario de datos y semilla.
- `.gitattributes` para conservar byte a byte los vectores.

#### Corregido

- La interfaz se sirve con estilos también al ejecutar el binario de `bin/` fuera de Development.

### Fase 8 — Interfaz web

#### Agregado

- Identidad «Atalaya EQ08» (propuesta): logotipo SVG original, paleta con contraste AA verificado y hoja de estilos propia, sin dependencias externas.
- Pantallas en español: Operar (ida), Operar (vuelta) con validación paso a paso, Solicitudes, Consultas, Nodos y Ajustes.
- Formularios de parámetros generados desde el perfil `GET /api/algorithms` (propio, del dueño en caché o mínimo de la tabla 4.2), con botón «Generar clave».
- Barra de estado (nodo, IP, puertos, oyente UDP, huella) y notificaciones en tiempo real por el circuito de Blazor.
- Filtro solo-LAN para la interfaz; la API sigue abierta a la LAN.
- Descargas del zip y del original de un resultado (abierto con la llave propia).
- Pruebas bUnit de los componentes clave y pruebas de host de las 6 pantallas.

### Fase 7 — Cliente de delegación

#### Agregado

- Proveedor remoto para los 19 algoritmos ajenos: elige al dueño (tabla 4.1; para reservados, el `teamNumber` menor), exige huella fijada y nodo en línea, y si no, muestra «no disponible» con el motivo.
- Peticiones firmadas con secretos en `CC-ENV-1` para el dueño, encabezados `X-CC-*`, HTTPS con huella fijada cuando ambos nodos lo ofrecen.
- Manejo de `200`, `202` (consulta de `jobId`) y `problem+json`; los paquetes recibidos se validan con §13.1 y los `result` se abren con la llave propia.
- Reenvío a bandejas ajenas con re-firma, conservando `producerNode` y `keyRef`.
- `tools/CentroCiber.MockNode`: nodo simulado EQ01 con `AESGCM`, usable en pruebas y desde la línea de comandos.
- Prueba de punta a punta entre dos nodos (EQ08 ↔ EQ09) para `HASHSHA` y `HMACSHA256`: forward → bandeja → aceptar → inverse delegado.

### Fase 6 — Descubrimiento y directorio

#### Agregado

- Anuncio `CC-BEACON` por UDP 5099 al iniciar, cada 30 s y `offline` al apagar, a `255.255.255.255` y al broadcast de cada interfaz; oyente con `ReuseAddress` que ignora anuncios propios y de otras versiones.
- Escaneo HTTP de respaldo de la /24 en los puertos 5001–5020 (500 ms, 64 en paralelo, ciclo automático limitado a 5 min).
- Directorio con alta manual, verificación de `status`/`certificate` (CN y huella), confianza en el primer uso, alerta de cambio de huella y paso a `offline` a los 90 s.
- Scripts `scripts/run-two-nodes.sh` y `.ps1` para levantar EQ08 y EQ09 en una sola máquina.
- Los clientes HTTP hacia otros nodos no usan el proxy del sistema.

### Fase 5 — API de proveedor

#### Agregado

- Endpoints `GET /api/status`, `/api/certificate`, `/api/algorithms`, `/api/keys/{keyId}` (siempre `E-KEY-NOT-FOUND`), `POST /api/requests/receive`, `/api/crypto/forward`, `/api/crypto/inverse`, `GET /api/jobs/{jobId}` y `/result`.
- Validación de peticiones `/api/crypto/*` con los 8 pasos de §13.2; resultados de `inverse` cifrados con `CC-ENV-1` para el solicitante.
- Errores `application/problem+json` con los 29 códigos del Anexo B; encabezados `X-CC-Node` y `X-CC-Protocol` en las respuestas.
- Cola de trabajos (tope síncrono de 30 s configurable, `202` con `jobId`, retención de 1 h, descarga solo para el solicitante).
- HTTPS en `5100 + teamNumber` con el certificado de identidad.
- Límite de 10 peticiones `/api/crypto/*` simultáneas (`E-BUSY`) y `acceptingPackages` desde Ajustes.
- Documento OpenAPI en `docs/api/openapi.json`, con una prueba que avisa si queda desactualizado.
- ADR 0001–0013 con las decisiones e interpretaciones del estándar.

### Fase 4 — Paquetes v2.0

#### Agregado

- Constructor de paquetes `package` y `result` con manifiesto v2.0 completo, firma de la cadena §8.4 y nomenclatura `EQ08_...` / `RES_EQ08_...` (§9.2).
- Contenido `multipart` con zip interno `part-NN.bin` y arreglo `parts` (§9.4).
- Reenvío con re-firma (§9.6).
- Validador con las 14 comprobaciones de §13.1 en orden, más `E-CERT-UNTRUSTED` para remitentes fijados, con reporte paso a paso para la interfaz. Hay una prueba por cada código (incluye zip-slip, zip-bomb, 4 archivos, timestamp viejo y futuro, y `packetId` repetido).
- Los datos de `datos.enc` y `resultado.enc` se guardan sin comprimir para que nunca superen la razón 100:1.
- Paquetes `package`, `result` y `multipart` de .NET verificados por Python.

### Fase 3 — Algoritmos propios

#### Agregado

- `HASHSHA` con SHA-256 y SHA-512, y `HMACSHA256` con clave ≥ 32 bytes; las comparaciones de `inverse` usan `CryptographicOperations.FixedTimeEquals` y las claves se borran de memoria.
- Contrato `IAlgorithmProvider` (`forward`/`inverse`) común a algoritmos locales y remotos.
- Vectores NIST FIPS 180-4 y RFC 4231 (casos 1–7) en las pruebas.

### Fase 2 — Identidad y primitivas

#### Agregado

- Identidad X.509 del nodo (§7): RSA-2048 autofirmado, `CN=EQ08, OU=Equipo 08, O=Centro de Ciberseguridad, C=MX`, 365 días, serie aleatoria de 72 bits, usos `digitalSignature` y `keyEncipherment`, guardada en PFX protegido por `CC_PFX_PASSWORD`.
- Firma RSA-PSS-SHA256 con sal de 32 bytes (§8.2), sobre híbrido `CC-ENV-1` (§8.3), hash canónico de `publicParameters` (§8.5) y cadena de firma (§8.4).
- Implementación independiente en Python (`tests/interop/`) que verifica lo producido por .NET y crea sobres que .NET abre, integrada en `dotnet test` y en la CI.

### Fase 1 — Base multiplataforma

#### Agregado

- Solución `CentroCiber.slnx` (.NET 10) con los proyectos `Web`, `Application`, `Crypto`, `Packaging`, `Discovery` e `Infrastructure`, pruebas y herramientas.
- `Directory.Build.props` (advertencias como errores, analizadores `latest`), administración central de paquetes y `dotnet-ef` como herramienta local.
- Constantes del protocolo, validadores de identificadores (§3), catálogo de errores (Anexo B) y diccionario oficial de algoritmos (§4.1).
- Modelo EF Core + SQLite con migración inicial y semilla de 38 registros.
- Configuración por `appsettings.json` y variables de entorno con prefijo `CC_`.
- Host Kestrel en `5000 + teamNumber` con `GET /api/status` mínimo.
- CI en Ubuntu y Windows, y publicación autocontenida `win-x64` y `linux-x64`.

#### Cambiado

- `.gitignore` ampliado para PFX, bases de datos, datos, secretos y `.env`.

[Sin publicar]: https://github.com/yaelrdf/Proyecto_Virologia_y_Criptografia_UPIICSA/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/yaelrdf/Proyecto_Virologia_y_Criptografia_UPIICSA/releases/tag/v1.1.0
