# Seguridad obligatoria en proyectos generados

Política 1.0.0, adoptada por instrucción del usuario el 2026-11-21.

Referencias consultadas el 2026-11-21
- https://microhackers.ai/es/ciberseguridad/owasp-top-10/
- https://top10.owasp.org/2025/
- https://asvs.owasp.org/ (ASVS 5.0.0)

## Objetivo de verificación
Incorporar seguridad desde requisitos hasta operación. Revisar las diez categorías OWASP Top 10:2025 y aplicar ASVS 5.0.0 L3 a los requisitos pertinentes a la aplicación. El nivel es un objetivo que debe demostrarse mediante la matriz y evidencias. La revisión de aplicabilidad pertenece al responsable de seguridad. Registrar las particularidades de aplicaciones locales, web, API, móviles, escritorio o agentes y añadir guías especializadas cuando corresponda.

## Matriz de implementación y pruebas
| Categoría 2025 | Controles a implementar según superficie | Evidencia mínima |
| --- | --- | --- |
| A01 Control de acceso | Denegación por defecto, autorización en servidor por rol y objeto, aislamiento de usuarios y tenants, protección de rutas y archivos, restricciones de salida para SSRF | Pruebas negativas entre roles y objetos, acceso anónimo, traversal y destinos de red |
| A02 Configuración | Servicios mínimos, privilegios mínimos, sin debug público, CORS con orígenes explícitos, cabeceras y cookies seguras según uso, entornos separados | Configuración revisada, tests de cabeceras, errores y exposición de servicios |
| A03 Cadena de suministro | Versiones y lockfiles, procedencia de paquetes, skills y plugins, inventario/SBOM, escaneo de CVE y secretos, CI con permisos mínimos y acciones fijadas | Informes de dependencias, secretos e inventario, revisión de builds y actualización |
| A04 Criptografía | TLS en transporte sensible, algoritmos mantenidos, hash de contraseñas mediante biblioteca adecuada, gestión y rotación de claves, minimizar datos | Revisión de configuración TLS, almacenamiento, claves y pruebas de acceso a datos |
| A05 Inyección | Consultas parametrizadas, validación por esquema, codificación contextual de salida, evitar interpretación de entradas como shell o código | SAST y pruebas de SQL/XSS/comandos/plantillas según intérpretes presentes |
| A06 Diseño | Modelo de amenazas, casos de abuso, límites de confianza y protección por diseño | Documento de amenazas, matriz ASVS y pruebas derivadas de cada abuso aplicable |
| A07 Autenticación | Sesiones revocables, recuperación segura, limitación de intentos, protección de credenciales y MFA para accesos sensibles | Pruebas de login, recuperación, expiración, revocación y abuso cuando exista identidad |
| A08 Integridad | Validar firmas de webhooks/actualizaciones, serialización segura, autorización de cambios críticos, integridad de artefactos y datos | Pruebas de firma inválida, replay, artefactos alterados y formatos no admitidos |
| A09 Logs y alertas | Eventos de acceso, permisos y fallos con datos sensibles redactados, logs protegidos, responsable y respuesta | Prueba de evento, redacción, alerta recibida y procedimiento de incidente |
| A10 Excepciones | Fallar de forma segura, transacciones y rollback, errores genéricos, límites de tamaño/tiempo y recursos, reintentos e idempotencia | Pruebas de timeout, entradas malformadas, fallos parciales y limpieza de recursos |

## Aplicación durante el desarrollo
1. Completar `02-DOCS/wiki/security/threat-model.md`, `asvs-matrix.md` y `operations.md`. Asignar responsable en `security/security-plan.json`.
2. Relacionar requisitos y tareas con riesgos, controles ASVS y criterios de aceptación. Leer la documentación versionada y las habilidades RSC pertinentes, especialmente `secure-coding` y `security-scan`. Si faltan, incorporarlas mediante el flujo de RSC respetando la autorización y compatibilidad de versión.
3. Configurar en el plan cuatro comandos reales de secretos, SAST, dependencias y pruebas negativas. Ejemplos de herramientas a evaluar por stack incluyen Gitleaks, Semgrep, pip-audit, npm audit y las pruebas propias. Instalar herramientas con versiones fijadas en el entorno aislado o imágenes verificadas. Revisar sus códigos de salida y configurar bloqueo de hallazgos altos/críticos. Registrar y resolver hallazgos explotables según el contexto.
4. Cada A01-A10 queda implementado o justificado como no aplicable, con evidencia, revisor y fecha. Documentar hallazgos y correcciones. El estado inicial pendiente bloquea el modo completo. Mantener evidencias actualizadas por cambio y enlazadas a código/commit.
5. Ejecutar `scripts/security-check.ps1` en Windows o `python scripts/security_check.py` en otros sistemas. El modo completo valida configuración y ejecuta todos los comandos. `--policy-only` comprueba la estructura del contrato y se usa al preparar la plantilla.
6. Revisar el PR con su bloque Security. Activar protección de rama, revisión humana en rutas críticas y el check `Security / security-gate` en GitHub. Revisar también los cambios al verificador y al workflow.
7. Antes de desplegar, ejecutar pruebas de seguridad de la aplicación funcionando en un destino autorizado, revisar configuración de producción y probar restauración, alertas y rollback. Automatizar también esas pruebas al definir el entorno real.

## Criterio de entrega
El plan completo pasa con herramientas y pruebas reales. La matriz ASVS está revisada. Los hallazgos altos/críticos aplicables están corregidos y comprobados. Los demás hallazgos tienen responsable y plazo. Las no aplicabilidades requieren revisión humana y evidencia. El despliegue exige la autorización prevista por el proyecto.

Las herramientas automáticas cubren parte de la verificación. El responsable debe revisar lógica de negocio, permisos y amenazas. Identificar el alcance verificado y las limitaciones en cada entrega, incluyendo pruebas no ejecutadas. Repetir revisiones ante cambios y vulnerabilidades nuevas.
