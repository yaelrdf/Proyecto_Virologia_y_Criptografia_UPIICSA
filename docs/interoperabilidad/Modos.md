# Modos de seguridad para la demostración

Desde la versión **1.2.0**, EQ08 puede aceptar paquetes y peticiones de equipos que no implementaron todas las protecciones del Estándar v2.0. La decisión completa está en el [ADR 0018](../arquitectura/decisiones/0018-security-modes.md); esta página es la guía práctica para el día de la demostración.

## 1. Qué modo usar

| Situación | Modo |
| --- | --- |
| Evaluación de conformidad, pruebas contra nodos que cumplen §13 | **Estricto** |
| El otro equipo firma y calcula bien los hashes, pero omite campos, usa otras mayúsculas o su reloj está desfasado | **Tolerante** |
| El otro equipo no firma, no manda certificado, no cifra los secretos o sus hashes no coinciden | **Demostración** |

Se cambia en **Ajustes → Seguridad y compatibilidad → Guardar**, sin reiniciar. La barra de estado muestra «Modo: …» en ámbar mientras no sea Estricto.

## 2. Antes de empezar

1. Arranca EQ08. Una instalación nueva ya está en **Demostración**.
2. En **Nodos**, agrega a cada equipo (anuncio UDP, **Buscar nodos** o **Alta manual**).
   - Si un equipo no publica certificado (o no se pudo verificar), su fila queda sin huella. En Demostración aparece **Confirmar sin huella ⚠**, que lo confirma por IP.
   - EQ08 nunca le manda secretos a ese nodo: solo se le pueden pedir algoritmos sin clave.
3. Revisa **Ajustes → Bitácora** y **Bandeja → Rechazos recientes** durante la demo.

## 3. Qué ver en cada pantalla

- **Bandeja / Solicitudes**:
  - la etiqueta **«⚠ Con advertencias (N)»**;
  - al abrir el paquete, la lista «Advertencias», por ejemplo «Paquete sin firma», «sourceNode «Equipo 5» se interpretó como EQ05» o «encryptedSha256 en otro formato».
- **Operar (ida / vuelta)**: un recuadro ámbar con lo que se aceptó del dueño, como una huella en minúsculas, un resultado sin cifrar o una respuesta en otro puerto.
- **Bitácora**: eventos `api.warning` con el nodo y el resumen.
- **API**: el encabezado `X-CC-Warnings: <n>`, que permite saber desde el otro nodo que EQ08 aceptó la petición con advertencias.

## 4. Conectividad

En Tolerante y Demostración, EQ08 además:

- espera más (tope síncrono de 60/120 s, trabajos remotos hasta 5/10 min, HTTP hasta 180/300 s);
- reintenta 3 veces (1 s, 3 s y 7 s) cuando el otro nodo no responde, tarda demasiado o devuelve `503`/`5xx`;
- si HTTPS falla, prueba HTTP; si el puerto anunciado no responde, prueba `5000+n` y lo recuerda;
- sigue intentando con nodos que aparecen fuera de línea y los vuelve a sondear;
- entiende `status`, `202`, `jobs` y anuncios UDP escritos con otras mayúsculas o con campos faltantes.

## 5. Probarlo sin los otros equipos

El `MockNode` imita a un equipo «descuidado»:

```bash
dotnet run --project tools/CentroCiber.MockNode -- --port 5001 --no-signature --lowercase-hashes --plain-result --fail-first 2
```

Opciones:

| Opción | Qué hace |
| --- | --- |
| `--no-cert` | Sin `/api/certificate` ni `certificado.pem`; los paquetes van sin huella ni firma |
| `--no-signature` | Firma del manifiesto vacía |
| `--lowercase-hashes` | Huella en minúsculas y `encryptedSha256` en mayúsculas |
| `--bad-timestamp` | `timestampUtc` atrasado 2 h |
| `--empty-thumbprint` | Huella vacía en `/api/status` |
| `--oaep-sha1` | Resultado con la clave envuelta con OAEP-SHA1 |
| `--plain-result` | Resultado sin cifrar |
| `--fail-first N` | Las primeras N peticiones responden `503 E-BUSY` |
| `--slow-ms X` | Tarda X ms en responder |

Luego, en EQ08:

1. Da de alta `127.0.0.1:5001` en **Nodos** y confírmalo.
2. En **Operar**, usa `AESGCM`.
   - En **Estricto** falla con el código del estándar.
   - En **Demostración** funciona y muestra las advertencias.

## 6. Al terminar

Vuelve a **Estricto** (o arranca con `CC_Node__SecurityMode=Strict`) y anota en la [matriz](Matriz.md), para cada equipo, en qué modo funcionó y qué advertencias aparecieron. Así cada equipo sabe qué le falta implementar.
