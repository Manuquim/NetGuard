# Matriz técnica OWASP ASVS 5.0.0 · NetGuard 0.6.0-rc1

Revisión de la PR #2, 18 de diciembre de 2026. Objetivo de evaluación L3 para requisitos aplicables. La evidencia disponible no acredita conformidad integral. El responsable humano debe decidir aplicabilidad, riesgos y aceptación antes de integrar.

## Inventario y alcance

Se cotejaron los 345 pares de identificador y nivel del [inventario del proyecto](../../../security/asvs-5.0.0.csv) con el CSV inglés de la [publicación oficial de OWASP](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release), SHA-256 `6124dba176dc563f66363a11ae0c47f9b86b8a4a84c66a793670bd196ed86cd5`. El CSV local es la referencia individual. Las rutas parten de la raíz del repositorio. La tabla resume grupos sin atribuirles cobertura adicional.

| Estado | Requisitos | Interpretación |
|---|---:|---|
| Evidencia parcial | 68 | Hay implementación o pruebas pertinentes. Revisar también el despliegue y los casos negativos. |
| Control implementado, pendiente de revisión | 9 | Ver pruebas y límites abajo. |
| Función ausente, confirmar alcance | 60 | GraphQL, WebSocket, federación, OAuth/OIDC y WebRTC no forman parte del diseño administrado actual. Confirmar V4.3, V4.4, V6.8, V7.6, V10 y V17 antes de excluir. |
| Por evaluar | 208 | Sin dictamen técnico individual. Ninguna fila se considera aprobada por el resultado de CI. |

## Evidencia de la versión administrada

| Requisitos seleccionados | Control observado | Evidencia y límite |
|---|---|---|
| V1.2.4–5 | Consultas parametrizadas y catálogo cerrado de comandos | membership.py, system_tools.py y pruebas de herramientas. Revisar aparte scripts ejecutados como root. |
| V2.4.1, V6.3.1 | Cinco fallos de acceso por IP en cinco minutos y concurrencia limitada | accounts.py y test_attempt_limit. Se confía en la IP del proxy. Falta ensayo de saturación. |
| V3.3.1–5 | Cookie __Host-ngdevice, Secure, HttpOnly, SameSite=Strict, Path=/ y sin Domain | gateway.py y ui_managed.cjs. Identifica el perfil del navegador. La sesión requiere además token e IP. |
| V3.4.2–6, V4.2.1–2 | Cabeceras de protección, origen restringido y validación de longitud del mensaje | web.py, central.py y test_web.py. Repetir con la configuración del proxy de destino. |
| V6.2.1, V6.2.5–9, V11.4.2 | Contraseña de 15 a 128 caracteres, PBKDF2-HMAC-SHA256, sal individual y 600 000 iteraciones | access.py, accounts.py e index.html. Falta validar todos los navegadores. |
| V6.3.2–3, V6.4.1–4, V6.5.3–4, V6.5.6, V11.5.1 | Alta local, TOTP administrativo, invitaciones de un uso y recuperación por códigos aleatorios | test_owner, test_expiry_admin y test_recovery_scope_and_failed_attempt. Para usuarios TOTP depende de la invitación. Ver controles TOTP. |
| V7.2.1–4, V7.3.1–2, V7.4.1–2, V7.4.4–5 | Sesión en memoria, caducidad a los 15 minutos de inactividad o a las 8 horas, revocación por versión | tests/test_central.py y tests/test_managed.py. El sondeo de estado y energía no prolonga la sesión. |
| V8.1.1–3, V8.2.1–3, V8.3.1–2, V8.4.2 | Autorización en servidor por identidad, nodo, módulo y campos de respuesta | [Modelo de amenazas](threat-model.md), gateway.py y test_invite_device_acl. Revisar visibilidad del inventario básico y acceso administrativo en cada destino. |
| V12.1.1, V12.1.3–4, V12.2.1 | HTTPS en el proxy, TLS 1.3 y autenticación mutua en el canal remoto, CRL opcional | tests/test_crl.py y central.py. La CA de laboratorio no acredita confianza pública ni revocación universal. |
| V13.3.2, V13.3.4, V14.1.1 | Separación de usuarios, datos y rotación de códigos | [Procedimiento de recuperación](operations.md). Comprobar cifrado de copias y permisos efectivos. |
| V15.2.4 | Bloqueos de versiones y hashes en CI | tools.lock y pki.lock. No cubren la cadena de suministro de cada sistema operativo. |
| V16.3.1–3, V16.5.1–3 | Eventos administrativos parciales y errores acotados | gateway.py, journal.py, central.py. Faltan trazabilidad completa de autenticación y denegaciones, alertas externas y custodia independiente. |

## Nueve controles de identidad pendientes de aprobación

Alcance limitado al panel administrado con members.db. Quedan fuera el panel histórico y las cuentas autónomas. [Criterios y ensayos](validacion-identidad.md) y [recuperación](operations.md).

| Referencia | Control y comprobación |
|---|---|
| V6.2.2 | Cambio en Cuenta con contraseña vigente y factor configurado. test_password verifica rotación de versión y rechazo de la sesión anterior. |
| V6.4.6 | El administrador inicia una recuperación. El titular decide la contraseña en su navegador aprobado. test_reset cubre destino, caducidad, sesión y reutilización. |
| V6.2.4 y V6.2.12 | [Filtro local](../../../security/passwords.md) en alta, cambio y recuperación. test_policy y test_password. Cobertura finita. |
| V6.3.5 y V6.3.7 | Avisos privados de acceso, fallos, dispositivos y credenciales. test_consumed, test_reset, test_password y ui_managed.cjs. Sin entrega externa. |
| V6.5.1 | Paso consumido en el alta, recuperación y cambio de contraseña con TOTP. test_consumed, test_owner y test_password. |
| V6.5.5 | Solo paso actual de 30 segundos. test_adjacent con reloj controlado. Requiere sincronización. |
| V13.3.1 | AES-GCM por semilla y credencial cifrada de systemd. test_vault y test_legacy_migration. El proceso autorizado puede descifrar. |

@Manuquim debe revisar la aplicabilidad, los riesgos residuales y el despliegue. Los controles automáticos no certifican ASVS.
