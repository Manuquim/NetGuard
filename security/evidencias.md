# Evidencias del control técnico de laboratorio

13 de diciembre de 2026 · revisión técnica de Codex sobre la rama seguridad/controles-03, base c7ef52f. El SHA exacto y los resultados de cada ejecución quedan en Security / security-gate. En el plan, implemented expresa que existe el mecanismo técnico indicado abajo. No representa cumplimiento integral de OWASP o ASVS. reviewed_by identifica al agente que hizo la revisión técnica del código y pruebas, sin atribuir una aprobación a ninguna persona. La aprobación personal exigida por REVIEW.md queda abierta en el PR. No desplegar.

| Control | Evidencia verificable | Alcance de la revisión |
|---|---|---|
| A01 | test_auth, test_history, test_isolation | API privada con token, origen restringido y rechazo de escrituras en Windows. |
| A02 | test_http_boundaries, test_default_observation | Cabeceras de protección, rutas permitidas, acceso por loopback y desactivación de cambios por defecto. |
| A03 | workflow, security/tools.lock, test_command_failures_block | Acciones por SHA, Gitleaks verificado, dependencias transitivas con hashes y auditoría del entorno. No cubre paquetes del sistema operativo. |
| A04 | backend/access.py, test_privacy, test_reject_redirect | Sal de 16 bytes, PBKDF2-SHA256 con 600000 iteraciones, comparación en tiempo constante y cliente HTTPS sin redirecciones. |
| A05 | test_reject, test_impact, backend/journal.py | Tipos y formatos de filtros, SQL parametrizado y procesos sin shell. El panel usa textContent para datos externos. |
| A06 | threat-model.md, test_reserved y test_no_fallback | Límites de confianza, simulación y rechazo sin ampliar ámbito. |
| A07 | test_limit, test_rotation_and_redaction, test_expiry, test_logout | Límite de intentos, rotación, caducidad y revocación verificadas sin credenciales reales. |
| A08 | test_plan_and_negative_controls, test_missing_check, workflow | Detección de evidencias ausentes y estados pendientes, integridad de descargas con SHA-256. No hay actualización automática firmada. |
| A09 | test_rotation_and_redaction, test_journal | Accesos y avisos en SQLite local. El log HTTP evita registrar rutas arbitrarias o credenciales. Pendiente integridad externa del registro. |
| A10 | test_invalid_framing, test_reject_redirect, test_command_failures_block | Límites de tamaño, rechazo de peticiones ambiguas, tiempos de espera y fallo del control ante error de herramienta. |

## Triaje de Bandit

La primera pasada indicó seis avisos medios. Cuatro B104 eran valores comodín de inventario y simulación. Se representan con IPv4Address(0) para distinguirlos del bind real, que continúa en loopback. B310 se resolvió con HTTPSConnection, destino fijo, sin reenvío del token por redirección. Para B103 se redujo el permiso del socket Unix de 0660 a 0620. La escritura de grupo permite la conexión del panel no privilegiado en Linux. El único nosec B103 está localizado y documentado en esa instrucción. No se excluyen reglas globalmente. Comprobar grupo dedicado, directorio 0750 y acceso de terceros en VM antes de cualquier despliegue.

## Reproducción

Python 3.12 en entorno virtual aislado, instalar con python -m pip install --only-binary=:all: --require-hashes -r security/tools.lock y verificar con python -m pip check. Gitleaks 8.30.1 en PATH. Hash del ZIP x64 Windows d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e. Linux se verifica en el workflow. Ejecutar python scripts/security_check.py desde la raíz de la copia Git. En Windows NG_LOCAL_TEST=1 añade la escucha temporal local. La política completa sigue devolviendo error ante revisión técnica vacía, evidencia ausente, controles pendientes, timeout o comando fallido.

## Límites de entrega

Responsable de seguimiento por titularidad del repositorio: @Manuquim. Antes de integrar, revisar cambios de seguridad y hallazgos de severidad baja de Bandit. Antes de desplegar, cerrar aplicabilidad ASVS, MFA, recuperación, pruebas en Debian y protección efectiva de rama. El plan de GitHub actual no permite configurar protección en este repositorio privado. Mantener el PR sin fusionar mientras falte revisión. No existe autorización de instalación.

## Ejecución Windows de desarrollo

El modo completo pasó con Python 3.12.14 y 27 pruebas, incluida la escucha local. Gitleaks no encontró secretos en la copia de trabajo ni en el historial disponible. pip-audit no identificó vulnerabilidades conocidas en el entorno aislado. Bandit registró cero avisos altos o medios tras el triaje anterior y cuatro bajos B404/B603 por importar subprocess y ejecutar procesos sin shell en agent.py e inventory.py. Se revisaron las dos llamadas: argumentos separados, herramientas locales de ruta restringida y timeout. Conservar su revisión en cada cambio de comandos. Responsable del seguimiento: titular del repositorio, antes de fusionar. Consultar la ejecución de GitHub para la verificación independiente del commit y su historial.
