# Matriz técnica ASVS 5.0.0 · 0.3

Referencia: [OWASP ASVS 5.0.0, publicación y CSV inglés](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release). SHA-256 del CSV consultado: 6124dba176dc563f66363a11ae0c47f9b86b8a4a84c66a793670bd196ed86cd5. La tabla resume evidencias de implementación, no una certificación. El [inventario de los 345 requisitos](../../../security/asvs-5.0.0.csv) conserva los niveles 1 a 3 originales, las referencias y los puntos sin prueba. No se declaran exclusiones definitivas. El responsable humano debe determinar la aplicabilidad final y revisar cada requisito antes de declarar cobertura L3.

| Requisitos | Comprobación o limitación | Evidencia |
|---|---|---|
| V1.2.4 y V1.2.5 | SQL con parámetros y procesos con lista de argumentos. Se revisó la separación entre filtros y comandos. | backend/journal.py, backend/agent.py, tests/test_policy.py |
| V2.4.1 | Límite del login y espera en IA. Faltan pruebas de carga general. | test_limit, backend/web.py |
| V3.4.2 a V3.4.6 | Sin CORS abierto, CSP, nosniff, no-referrer y bloqueo de marcos. | test_http_boundaries |
| V4.2.1 y V4.2.2 | Un solo Content-Length y rechazo de Transfer-Encoding en POST. Solo se ensaya HTTP local. | test_invalid_framing |
| V6.2.1, V6.2.8 y V6.2.9 | 15 a 128 caracteres, derivación de la entrada UTF-8 sin recorte. Faltan comparación con contraseñas filtradas y MFA. | backend/access.py y test_setup |
| V7.2.1 a V7.2.4, V11.5.1 | Identificador opaco en memoria generado por secrets, verificación en servidor y sustitución al entrar. | test_rotation_and_redaction |
| V7.3.1, V7.3.2 y V7.4.1 | Inactividad 15 min, límite absoluto 8 h y revocación al salir. | test_expiry, test_logout |
| V8.2.1 y V8.2.2 | Autorización en servidor y separación de origen de muestras. Un administrador. | test_history, test_isolation, test_journal |
| V15.2.4 | Dependencias Python de auditoría fijadas, aplicación con biblioteca estándar. Revisar aparte los binarios del SO. | security/tools.lock y workflow |
| V16.3.1 y V16.3.2 | Altas y accesos, rechazos de sesión y acciones registradas parcialmente. Sin registro completo de cada lectura. | test_rotation_and_redaction |
| V16.5.1 a V16.5.3 | Mensajes genéricos, rechazo de fallos de API, sin ampliación automática de ámbito. | test_reject_redirect, test_no_fallback |

La revisión de permisos efectivos, actualizaciones del SO, TLS del proveedor, respaldo, alertas externas y resistencia a manipulación requiere el entorno de destino autorizado. Los módulos de OAuth, WebRTC, GraphQL y WebSocket no aparecen en la arquitectura actual. Revalidar si se añaden.
