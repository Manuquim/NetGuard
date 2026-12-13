# Modelo de amenazas · NetGuard 0.3
13 de diciembre de 2026. Alcance de laboratorio. Responsable operativo por CODEOWNERS: @Manuquim. Se requiere revisión personal antes de integrar cambios de seguridad.

## Fronteras y activos

- Navegador → HTTP en loopback → API. En Linux se espera el origen local del túnel SSH. Un solo administrador. Se confía en la cuenta del sistema y la integridad del PC. Un equipo multiusuario sin aislamiento queda fuera del entorno admitido.
- Panel → SQLite. Direcciones, nombres de proceso y eventos son datos privados. El token de sesión solo reside en memoria. El hash de contraseña, la base y las claves de API nunca entran en el repositorio.
- Panel → socket Unix → agente root → herramientas del host y Docker. La pertenencia al grupo netguard permite alcanzar al agente. Tratarla como acceso privilegiado. Un proceso comprometido del panel pertenece a esa frontera. Los metadatos de contenedores y sockets son datos no confiables.
- Panel → HTTPS a api.openai.com, solo con clave y acción del administrador. Salen cuatro recuentos. La respuesta se trata como texto. No existe un canal de ejecución de instrucciones de IA.
- Repositorio → Actions. Los PR pueden contener código arbitrario. Se usan runners desechables, lectura del repositorio, sin secretos de despliegue ni credenciales persistidas.

## Escenarios y controles

| Abuso | Prevención y fallo esperado | Evidencia y límite |
|---|---|---|
| Solicitud de otra web o sesión caducada | Host y origen exactos, JSON, token aleatorio, expiración y 401/403 | test_auth, test_expiry, test_invalid_framing. No se debe publicar el puerto. |
| Apropiación del alta | Archivo exclusivo, alta única en demo y credencial previa en Linux | test_setup. Realizar la primera ejecución en PC privado. |
| Inyección en reglas o rutas | Rutas web enumeradas, argumentos sin shell, direcciones y puertos tipados, consultas parametrizadas | test_http_boundaries, test_reject. Auditar datos procedentes del sistema. |
| Interrupción del acceso | Observación de fábrica y simulación sin cambios en Windows | test_default_observation, test_isolation y test_reserved. Ensayar recuperación antes de habilitar control en Linux. |
| Fuga hacia terceros | Destino HTTPS fijo, rechazo de redirección y límite de respuesta | test_privacy y test_reject_redirect, con simulación. |
| Paquete manipulado o fallo del escáner | Hashes y versiones fijas, fallos y timeout devuelven error | tests/test_gate.py. La revisión de cambios del propio flujo requiere una persona. |

## Riesgo residual
La disponibilidad del host, el compromiso del administrador, el abuso por procesos locales, el acceso a Docker y la saturación por conexiones concurrentes requieren controles del sistema adicionales. No se declara seguridad de producción. La matriz y el plan de operación delimitan la evaluación pendiente.
