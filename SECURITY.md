# Política de seguridad

El nodo EQ08 es un **proyecto académico** para una red local de pruebas. No está pensado para producción ni para Internet. Aun así, tomamos en serio los fallos de seguridad.

## Cómo reportar una vulnerabilidad

- **No abras un issue público** con detalles explotables.
- Usa el aviso privado de GitHub (*Security → Report a vulnerability*) del repositorio o escribe a un integrante del equipo. <!-- TODO: integrantes — correo de contacto de seguridad -->
- Incluye: versión o commit, pasos para reproducir, impacto esperado y, si la tienes, una propuesta de corrección.
- Respondemos en un máximo de 5 días hábiles durante el semestre.

## Alcance

Dentro del alcance: la API REST (`/api/*`), la validación de paquetes (§13.1), los sobres `CC-ENV-1`, la firma RSA-PSS, el descubrimiento y la confianza (TOFU), el filtro solo-LAN de la interfaz y el manejo de secretos.

Fuera del alcance: ataques de denegación de servicio volumétricos en la LAN, ataques físicos a las máquinas de la demo e ingeniería social.

## Manejo del PFX y de las contraseñas

- La identidad del nodo es `data/identidad.pfx` (RSA-2048), protegido con la contraseña de **`CC_PFX_PASSWORD`** (o *user-secrets* en desarrollo). Nunca va en `appsettings*.json`, en la base de datos ni en el repositorio.
- En Linux el PFX se crea con permisos `600`. En Windows, guarda la carpeta `data` en un perfil de usuario no compartido.
- Si sospechas que el PFX o su contraseña se filtraron, detén el nodo, borra `data/identidad.pfx`, define una contraseña nueva y vuelve a arrancar. La huella cambiará y los demás nodos tendrán que confirmarla de nuevo (§6.3). Avísales.
- Las claves de algoritmos (por ejemplo, la clave HMAC) llegan dentro de sobres `CC-ENV-1`, se usan y se borran de memoria. **Nunca** se guardan ni se registran en bitácoras, URL, encabezados ni `manifest.json`.

## Lo que nunca debe subirse al repositorio

- `*.pfx`, `*.p12`, llaves privadas reales, contraseñas, `.env`, `secrets*.json`.
- Bases de datos (`*.db`) ni la carpeta `data/` o `storage/`.
- Paquetes recibidos de otros equipos.

`.gitignore` cubre estos casos. La **única** excepción es `vectores/EQ08/privada-PRUEBA.pem`: una llave **solo de prueba**, generada para los vectores públicos, que no es la identidad real del nodo.

## Modos de seguridad (desde 1.2.0)

En **Ajustes → Seguridad y compatibilidad** se elige qué acepta el nodo de los demás ([ADR 0018](docs/arquitectura/decisiones/0018-security-modes.md)):

- **Estricto**: el Estándar v2.0 al pie de la letra. Úsalo para la evaluación de conformidad.
- **Tolerante**: acepta campos vacíos y formatos alternos, pero rechaza firmas, hashes y huellas presentes e incorrectos.
- **Demostración** (el modo por omisión en una instalación nueva): acepta paquetes **sin firma o con firma inválida**, secretos y resultados **sin cifrar**, duplicados y relojes desfasados. Todo queda marcado con ⚠.

> ⚠️ **Demostración no es seguro.** Un paquete aceptado en este modo no prueba quién lo envió ni que no se modificó, y un resultado en claro viaja legible por la red. Úsalo solo en la LAN del laboratorio, para la demostración con equipos que no implementaron todas las protecciones. Cambia a **Estricto** al terminar, en Ajustes o con `CC_Node__SecurityMode=Strict`.

En ningún modo se relajan los límites de tamaño, la protección contra zip-bomb, la lectura del zip solo en memoria, los nombres de archivo locales ni el filtro solo-LAN. Lo que EQ08 **envía** siempre cumple el estándar: nunca manda secretos sin cifrar.

## Controles implementados

- Las comparaciones de hash, MAC, huella y firma usan `CryptographicOperations.FixedTimeEquals`.
- Los zips se leen en memoria, con validación de nombres (sin rutas, `..` ni ocultos), del número de entradas, del tamaño descomprimido (≤ 200 MB) y de la razón de compresión (≤ 100:1).
- Anti-repetición por `packetId` y `requestId`, y ventana de ±10 min (en modo Estricto; ver «Modos de seguridad»).
- Ningún campo vacío o nulo provoca un error interno (`500`): siempre se responde con un código `E-*`.
- HTTPS hacia otros nodos solo si la huella del certificado TLS coincide con la fijada.
- La interfaz web solo responde a IP privadas o de loopback.
- Límite de 10 peticiones criptográficas simultáneas (`E-BUSY`).
