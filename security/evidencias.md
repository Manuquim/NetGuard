# Evidencias del control técnico de laboratorio · 0.6.0-rc1

Revisión de la PR #2 sobre código f1e990b, 17 de diciembre de 2026. El plan enlaza evidencias por categoría. El estado implemented indica presencia de mecanismos, sin dictamen de cumplimiento ASVS ni aprobación humana. Las referencias de la versión 0.3 se preservan como historial. Prevalecen la [matriz actual](../02-DOCS/wiki/security/asvs-matrix.md), el [modelo de amenazas](../02-DOCS/wiki/security/threat-model.md) y el [procedimiento de recuperación](../02-DOCS/wiki/security/operations.md).

| Categoría | Evidencia adicional | Límite |
|---|---|---|
| A01 | test_invite_device_acl y test_owner | Permisos por nodo, módulo y perfil. La cookie identifica un navegador. |
| A02 | install-server.sh, unidad administrada y plantilla de proxy | Verificar configuración HTTPS real y titularidad de archivos antes de desplegar. |
| A03 | pki.lock, tools.lock, updates.py | Los metadatos de GitHub no autorizan la instalación. |
| A04 | tests/test_crl.py, central.py y accounts.py | Se distingue mTLS entre nodos del TLS web. Custodia de semillas pendiente. |
| A05 | membership.py, system_tools.py | Parámetros de datos separados de sentencias y argumentos restringidos. |
| A06 | Modelo de amenazas y pruebas de energía | Señal ausente distinta de consumo cero. Revisar confianza del medidor. |
| A07 | test_recovery_scope_and_failed_attempt, test_password_factor_replay | En una cuenta efímera con reloj controlado se aceptó el paso inicial tras crear o recuperar el fundador. La repetición tras el primer login fue rechazada. También se aceptaron los pasos adyacentes en ensayos separados. Ver V6.5.1 y V6.5.5 antes de aprobar. |
| A08 | test_gate.py, test_server_dependencies.py | Rechazo de controles incompletos y diagnóstico antes de APT. |
| A09 | gateway.py y central.py | Eventos administrativos parciales. No se acredita registro completo ni alertas externas. |
| A10 | test_energy.py, test_server_dependencies.py y ensayo de instalación | Fallo de señal y cancelación controlada. Validar además el entorno de destino. |

Para reproducir el control completo usar el entorno Linux del workflow Security, instalar ambos archivos de dependencias con hashes, verificar Gitleaks y ejecutar scripts/check_bandit_sites.py y scripts/security_check.py. Revisar el resultado del commit de combinación del PR y las omisiones por plataforma. La prueba de navegador tests/ui_managed.py se ejecuta por separado.

## Historial de 0.3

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

La primera pasada indicó seis avisos medios. Cuatro B104 eran valores comodín de inventario y simulación. Se representan con IPv4Address(0) para distinguirlos del bind real, que continúa en loopback. B310 se resolvió con HTTPSConnection, destino fijo, sin reenvío del token por redirección. Para B103 se redujo el permiso del socket Unix de 0660 a 0620. La escritura de grupo permite la conexión del panel no privilegiado en Linux. El nosec B103 está localizado y documentado en esa instrucción. No se excluyen reglas globalmente. Comprobar grupo dedicado, directorio 0750 y acceso de terceros en VM antes de cualquier despliegue.

## Reproducción

Python 3.12 en entorno virtual aislado, instalar con python -m pip install --only-binary=:all: --require-hashes -r security/tools.lock y verificar con python -m pip check. Gitleaks 8.30.1 en PATH. Hash del ZIP x64 Windows d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e. Linux se verifica en el workflow. Ejecutar python scripts/security_check.py desde la raíz de la copia Git. En Windows NG_LOCAL_TEST=1 añade la escucha temporal local. La política completa sigue devolviendo error ante revisión técnica vacía, evidencia ausente, controles pendientes, timeout o comando fallido.

## Límites de entrega

Responsable de seguimiento por titularidad del repositorio: @Manuquim. Antes de integrar, revisar los cambios de seguridad y las excepciones puntuales de Bandit. Antes de desplegar, cerrar aplicabilidad ASVS, MFA, recuperación, pruebas en Debian y protección efectiva de rama. El plan de GitHub actual no permite configurar protección en este repositorio privado. Mantener el PR sin fusionar mientras falte revisión. No existe autorización de instalación.

## Ejecución previa en Windows · cb55a2a

El modo completo pasó con Python 3.12.14 y 27 pruebas, incluida la escucha local. Gitleaks no encontró secretos en la copia de trabajo ni en el historial disponible. pip-audit no identificó vulnerabilidades conocidas en el entorno aislado. Bandit registró cero avisos altos o medios tras el triaje anterior y cuatro bajos B404/B603 por importar subprocess y ejecutar procesos sin shell en agent.py e inventory.py. Se revisaron las dos llamadas: argumentos separados, herramientas locales de ruta restringida y timeout. Conservar su revisión en cada cambio de comandos. Responsable del seguimiento: titular del repositorio, antes de fusionar. Consultar la ejecución de GitHub para la verificación independiente del commit y su historial.

## Cierre técnico de los cuatro avisos bajos B404 y B603

Los dos adaptadores ya no importan subprocess ni construyen lanzamientos independientes. backend/system_tools.py reúne las operaciones. En Windows se usa la ruta de sistema obtenida de la API nativa, tres invocaciones invariables, PowerShell sin perfiles con módulo del sistema y entorno mínimo. En Linux se comprueban ejecutables del sistema, propietario y permisos, comandos admitidos, identificadores Docker completos y descriptores de red. Las políticas se generan con compile_rule y viajan por stdin. No se admiten comandos arbitrarios desde la API. Se conservan límites temporales y ejecución sin shell.

Bandit avisa incluso cuando el proceso es necesario y los argumentos están limitados. Se aceptan de manera localizada B404 en la importación y B603 en el único lanzamiento, sujetos a revisión personal del PR. No se afirma que la pasada bruta esté vacía. La excepción B103 previa sigue limitada al socket Unix. El control principal usa -l y falla desde severidad baja. scripts/check_bandit_sites.py vuelve a revisar todo backend con --ignore-nosec. Falla si las tres ubicaciones lógicas, instrucciones o identificadores difieren o si Bandit no completa el análisis.

Pruebas: tests/test_system_tools.py comprueba argumentos, aislamiento, rechazo de operaciones desconocidas, tipos, protección de la escritura y catálogo de excepciones. En Windows se comprueban las lecturas locales reales con NG_LOCAL_TEST=1. Las pruebas de namespace y nft de Linux usan procesos simulados. Falta validar en una VM autorizada el propietario y las rutas de los binarios, el grupo del socket y la disponibilidad efectiva de las utilidades. Estos cambios no permiten desplegar ni sustituir la revisión humana.

A07 · 18 de diciembre de 2026. [Nueve controles de identidad administrada](../02-DOCS/wiki/security/validacion-identidad.md). Pendiente de revisión humana.
