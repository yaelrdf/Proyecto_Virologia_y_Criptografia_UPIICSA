# ADR 0018 — Modos de seguridad: Estricto, Tolerante y Demostración

- **Estado:** Aceptada (decisión del equipo para la demostración con todos los equipos)
- **Fecha:** 2026-11-30
- **Modifica:** ADR 0014, 0016 y 0017 (en los modos relajados)

## Contexto

En las pruebas en la LAN hay equipos que no implementaron todas las protecciones del Estándar v2.0. Por ejemplo:

- mandan la huella, el certificado o la firma vacíos, o no los mandan;
- escriben los hashes en mayúsculas o en Base64, y las fechas en otro formato;
- usan RSA-OAEP-SHA1 o un AAD vacío en los sobres, o mandan los secretos sin cifrar;
- su reloj está desfasado varios minutos;
- sus nodos responden lento o fallan de forma intermitente.

EQ08 rechazaba todo eso con su código `E-*`, como pide el estándar. Además, algunos campos nulos (p. ej. `tagBase64: null`) terminaban en una excepción y en un `500 E-INTERNAL`.

El equipo pidió un ajuste para elegir el nivel: estricto o relajado, con la máxima compatibilidad posible para la demostración.

## Decisión

### 1. Tres modos, elegibles en **Ajustes → Seguridad y compatibilidad**

| Modo | Regla |
| --- | --- |
| **Estricto** | El estándar al pie de la letra (el comportamiento de la 1.1.0). |
| **Tolerante** | Acepta campos vacíos u omitidos y formatos alternos (los normaliza y avisa). **Rechaza** lo que viene presente e incorrecto: firma, hash, huella fijada distinta y duplicados. |
| **Demostración** | Acepta todo lo que se pueda leer. Cada verificación que falla se vuelve una **advertencia ⚠**. |

- **Por omisión:** una instalación nueva arranca en **Demostración**, por decisión del equipo para la demostración. La migración `AddSecurityModes` también deja así las bases de datos existentes.
- **Cambio sin reiniciar:** se guarda en `Settings.SecurityMode` y surte efecto al guardar.
- **Forzar al arrancar:** `CC_Node__SecurityMode=Strict|Tolerant|Demo`. Así lo hacen las pruebas automáticas, que corren en Estricto salvo las de modos.

### 2. Matriz de recepción (§13.1)

Implementada en `PackageValidator.ValidateRelaxedAsync`.

| Paso | Estricto | Tolerante | Demostración |
| --- | --- | --- | --- |
| #3 estructura | 3 nombres exactos en la raíz | Nombres sin distinguir mayúsculas, dentro de una carpeta, extras ignorados; sin `certificado.pem` = «sin firma» | igual |
| #5 manifiesto | ADR 0014/0016 | Llaves en otras mayúsculas o `snake_case`, números como texto. Los campos firmados faltantes se completan: `packetId` local, `sourceNode` del certificado o de `X-CC-Node`, `packetType` según el archivo y `timestampUtc` = recepción | igual |
| #6 versión | `2.0` | `2`, `2.0.x` o vacía → ⚠ | cualquiera → ⚠ |
| #7 algoritmo | id = código | Código sin distinguir mayúsculas; si el id no coincide, se deduce ⚠ | código desconocido ⚠ |
| #8 hash | exacto | Hex mayúscula o minúscula, o Base64; vacío ⚠; distinto `E-HASH` | distinto ⚠ |
| #9 parámetros | exacto | vacío ⚠; distinto `E-PARAMS-HASH` | distinto ⚠ |
| #10 certificado | RSA-2048, CN, vigente | Primer certificado del PEM o DER en Base64. CN, tamaño y vigencia → ⚠. Vacío = «sin firma» ⚠ | ilegible ⚠ |
| #11 huella | exacta | Normaliza `:`, espacios y minúsculas; vacía ⚠; distinta `E-CERT-THUMBPRINT` | distinta ⚠ |
| #12 firma | PSS | vacía = «sin firma» ⚠; PKCS#1 v1.5 ⚠; inválida `E-SIGNATURE` | inválida ⚠ |
| #13 tiempo | ±10 min | ±24 h | sin límite (⚠ si pasa de 10 min) |
| Huella fijada | `E-CERT-UNTRUSTED` | `E-CERT-UNTRUSTED` | ⚠ |
| #14 duplicado | `E-DUPLICATE` | `E-DUPLICATE` | ⚠ (con un `packetId` local nuevo) |

La firma se verifica siempre sobre los valores **originales** de la cadena §8.4, no sobre los completados.

### 3. Peticiones a `/api/crypto/*` (§13.2)

En `CryptoRequestHandler.HandleRelaxedAsync`:

- **Firma y certificado del solicitante:**
  - pueden faltar; si falta el certificado, se usa el guardado en Nodos;
  - `requesterNode` se deduce del certificado o de `X-CC-Node`;
  - la firma con PKCS#1 v1.5 se acepta con ⚠.
- **Campos de la petición:** los faltantes se completan (`requestId`, `targetNode`, fecha, `operation` según la ruta, `payloadMode`).
- **Opciones y secretos:** se normalizan los alias (`hash`, `sha256`, `secret`…), y los nombres desconocidos se ignoran con ⚠ (`InputNormalizer`).
- **Sobres de secretos**, en Tolerante y Demostración: se aceptan la etiqueta pegada, el AAD vacío, el destinatario vacío o distinto (si la llave abre, era nuestro), **RSA-OAEP-SHA1** y claves AES de 16/24 bytes.
- **Solo en Demostración:**
  - `secrets` como objeto en claro;
  - clave HMAC en hex o texto, o de menos de 32 bytes;
  - RSA PKCS#1 v1.5 en la llave envuelta;
  - `inverse` **sin certificado del solicitante** → `result` **sin cifrar**, con `resultEnvelope: null` y el aviso en `verification.detail`. En Tolerante, ese caso es `E-CERT`.
- **Advertencias:** se registran como `api.warning` en la bitácora. La respuesta lleva `X-CC-Warnings: <n>`, solo el número.

### 4. Lado cliente y conectividad

- **Respuestas de otros nodos:** se leen con tolerancia (`LooseContracts`): `/api/status`, `202`, `/api/jobs/{id}`, y un zip envuelto en JSON en Base64.
- **Anuncios UDP** (`BeaconCodec.DecodeLoose`): se aceptan sin huella, sin `teamNumber`, sin IP (se usa la del remitente) y con otras mayúsculas.
- **Resultados delegados:** se abren con los sobres no estándar. En Demostración, también en claro.
- **Nodos:**
  - la huella vacía en `status` y las advertencias del certificado no impiden verificar;
  - en Demostración se puede **confirmar por IP** un nodo sin certificado; nunca se le mandan secretos, porque EQ08 no envía secretos sin cifrar.
- **Reintentos** (`RemoteAlgorithmProvider.SendResilientAsync`):
  - se reintenta 3 veces (1 s, 3 s y 7 s, o lo que diga `Retry-After`) ante un error de red, tiempo agotado, 408, 429 o 5xx;
  - hay respaldo de HTTPS a HTTP y al puerto `5000+n`, y se recuerda el puerto que respondió;
  - un `404` transitorio en `/api/jobs` no detiene la espera.
- **Nodo «fuera de línea»:** se intenta igual; los modos relajados también lo sondean para recuperarlo.
- **Tiempos** (`TimeoutProfile`):

| Valor | Estricto | Tolerante | Demostración |
| --- | --- | --- | --- |
| Tope síncrono del proveedor | 30 s | 60 s | 120 s |
| Espera de trabajos remotos | 2 min | 5 min | 10 min |
| HTTP a otros nodos | 100 s | 180 s | 300 s |
| Verificación y alta manual | 5 s | 10 s | 20 s |
| Intento de escaneo | 0.5 s | 1 s | 2 s |
| Fuera de línea tras | 90 s | 3 min | 10 min |
| Retención de resultados | 1 h | 4 h | 24 h |
| Escaneo automático mínimo | 5 min | 5 min | 2 min |
| Peticiones simultáneas | 10 | 10 | 20 |

### 5. Invariantes que **no** se relajan en ningún modo

- Cuerpo ≤ 50 MB, zip-bomb (≤ 200 MB y razón ≤ 100:1), zip cifrado rechazado y lectura del zip solo en memoria.
- El nombre en disco siempre es un UUID local, nunca el `packetId` del remitente. Un `packetId` como `../../etc/passwd` se reemplaza.
- Lo que EQ08 **envía** sigue siendo v2.0 estricto: firma PSS, sobres OAEP-SHA256 y nunca secretos propios en claro.
- La interfaz responde solo en la LAN; nada de secretos en logs, BD ni URLs; el pin de TLS se respeta (salvo el respaldo a HTTP en Demostración).
- **En todos los modos**, un campo nulo o vacío produce un `4xx` con su código, nunca un `500` (endurecimiento de `EnvelopeCrypto`, `ResultEnvelopeOpener`, `RsaPss`, `CertificateTools` y `PackageNaming`).

## Consecuencias

- EQ08 puede intercambiar paquetes con todos los equipos durante la demostración, y cada desvío queda a la vista: ⚠ en la Bandeja, Solicitudes, Consultas, Operar y la bitácora, más la insignia «Modo: …» en la barra de estado.
- **Riesgo aceptado:** en Demostración, un paquete sin firma o con firma inválida no prueba quién lo envió ni que no se modificó, y un resultado en claro viaja legible por la LAN. Por eso el modo se anuncia en la interfaz, y [SECURITY.md](../../../SECURITY.md) indica que no se use fuera del laboratorio.
- Para la evaluación de conformidad, el nodo se cambia a **Estricto**; las pruebas de §13 corren en ese modo.
- **ADR 0017** sigue vigente en Estricto. Sus exclusiones (OAEP-SHA1, AAD vacío) solo se levantan en los modos relajados.
- Pruebas: `SecurityModeMatrixTests` (Packaging), `SecurityModeCryptoTests` (Crypto), `SecurityModeApiTests`, `DelegationModeTests` y `LooseDiscoveryTests` (Api), y las pruebas bUnit de la insignia, la etiqueta y «Confirmar sin huella».
