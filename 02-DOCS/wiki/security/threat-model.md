# Modelo de amenazas de NetGuard 0.6.0-rc1

Revisión técnica del 17 de diciembre de 2026 sobre el código f1e990b de la PR #2. Responsable de la decisión y de los riesgos pendientes: @Manuquim. Se requiere revisión personal antes de integrar. El alcance es la instalación administrada de laboratorio. La exposición pública y el despliegue necesitan una evaluación propia.

## Activos y límites de confianza

1. **Cliente → proxy HTTPS → panel.** Navegador, aplicación web instalada y lanzador usan el mismo origen. El cliente conserva una cookie de dispositivo y preferencias. La sesión reside en memoria. El proxy termina TLS y debe sustituir las cabeceras de IP y protocolo. El panel escucha en 127.0.0.1:8950, valida Host y Origin y solo debe estar detrás de un proxy local de confianza. Otro proceso local puede presentar cabeceras falsas. No publicar el puerto interno.
2. **Panel → datos de identidad.** El usuario de servicio netguard accede a /var/lib/netguard/members.db, al histórico y al socket del agente. La base guarda la contraseña derivada con sal, semillas TOTP cifradas con AES-256-GCM y vinculadas al nombre de cuenta, permisos y huellas de dispositivos, invitaciones, códigos y vinculación. Protegerla como un secreto, incluidas las copias. Un administrador del sistema o un proceso comprometido con acceso de escritura puede alterar el control de acceso.
3. **Panel → agente privilegiado.** El agente ejecuta operaciones limitadas sobre el sistema y contenedores. El grupo netguard es privilegiado. Datos de red, nombres de proceso, respuestas de Docker y archivos de medidor se consideran entradas externas. La observación es el valor inicial. Los permisos del panel por sí solos no activan el cortafuegos.
4. **Panel → nodos remotos opcionales.** El modo remoto depende de configuración administrativa, Tailscale, mTLS y comprobación de claves. El control CRL exige configuración expresa y distribución de listas. El proxy web tiene una cadena de confianza distinta. No inferir cobertura CRL del navegador por los ensayos entre nodos.
5. **Instalador y actualizaciones.** El instalador ejecuta código como root. Revisar origen y revisión antes de ejecutarlo. La autorización para APT se limita a paquetes del sistema. El temporizador consulta metadatos de GitHub, sin aplicar versiones. El flujo de CI usa permisos de lectura, herramientas fijadas y ejecución en un entorno desechable.
6. **Modos separados.** El modo demo, el panel monousuario histórico y la integración opcional de resumen externo no forman parte del acceso administrado. No mezclar sus credenciales, puertos ni procedimientos. La API administrada carece de operación de resumen mediante IA.

## Decisiones de acceso

| Identidad | Alcance efectivo |
|---|---|
| Fundador | Inicialización exclusiva en consola. Administra usuarios, otros administradores y sus dispositivos. No se elimina ni pierde su rol desde la API. Se protege su última aprobación. |
| Administrador | Administra usuarios ordinarios. No crea administradores ni modifica a otros administradores o al fundador. Puede consultar la lista administrativa. |
| Usuario | Solo nodos asignados. El permiso base revela inventario, conexiones y aplicaciones. Los módulos adicionales se deciden por nodo. |
| Sin sesión válida | Sin inventario ni operaciones autorizadas. Se permiten recursos de inicio, autenticación y canje de invitación. |

En gateway.py se verifican sesión, servidor y operación. Se filtran histórico, eventos, información CRL y confirmación de reglas según las concesiones. La ruta y el cortafuegos se comprueban por separado aunque ambos puedan dar el rol interno operador. La ocultación de opciones del menú es solo una ayuda de interfaz.

## Escenarios de abuso y comprobaciones

| Prioridad de revisión | Escenario y respuesta esperada | Evidencia y límite |
|---|---|---|
| Alta | Reclamar el primer acceso o reutilizar una invitación. El panel exige fundador preexistente. El canje está ligado al nombre y vence en 30 minutos. | tests/test_managed.py. La entrega privada de la invitación depende del administrador. |
| Alta | Robo de contraseña, sesión o cookie. TOTP obligatorio para administración, configurable en usuarios. Aprobación por referencia, sesión ligada a IP y cookie. | tests/test_central.py y tests/ui_managed.cjs. Una cookie copiada no acredita hardware. Un cambio de IP puede forzar nueva autenticación. |
| Alta | Escalada entre nodos o módulos. Rechazar operaciones sin permiso en servidor e invalidar sesiones tras retirar dispositivos. | tests/test_managed.py. Revisar permisos al cambiar el inventario remoto. |
| Alta | Pérdida del autenticador o restauración de una copia antigua. Rotar factores, dispositivos del fundador, invitaciones y códigos. | [Recuperación](operations.md). Una copia antigua puede reactivar permisos o secretos revocados. |
| Alta | Cortar el acceso de administración o aprovechar entradas del sistema. Observación inicial, acciones temporales, validación de reglas y catálogo de comandos. | tests/test_policy.py y tests/test_system_tools.py. Conservar consola independiente y evaluar Docker, UFW e Incus por destino. |
| Alta | Sustituir identidad de nodo o cadena de certificados. Validar anclas, fijaciones, caducidad y revocación configurada. | tests/test_crl.py y tests/test_central.py. Verificar actualización de listas y recuperación de claves en el entorno destino. |
| Media | Manipular el medidor o enviar datos caducados. Rechazar valores inválidos y distinguir ausencia de señal de cero. | tests/test_energy.py. Proteger al productor y el directorio de entrada. |
| Alta | Ejecutar paquetes imprevistos o modificar CI. Exigir consentimiento interactivo, bloquear ante errores y cotejar hashes. | tests/test_server_dependencies.py, tests/test_gate.py y [ensayo](../../instalacion-06.md). Hay que revisar también el propio flujo de CI. |
| Media | Saturación o investigación incompleta. Límites de conexiones y de intentos, registro parcial de operaciones. | backend/gateway.py y backend/accounts.py. Quedan pendientes carga, alertas, trazabilidad integral y custodia externa de registros. |

La prioridad indica qué revisar primero. No constituye una clasificación de vulnerabilidades confirmadas. Antes de exposición pública, el responsable debe revisar el proxy, la protección de TOTP y copias, la limitación de solicitudes y las alertas. Ver [matriz ASVS](asvs-matrix.md).

## Identidad administrada · revisión del 18 de diciembre

El robo aislado de SQLite permite ataques fuera de línea contra contraseñas derivadas. La clave de semillas se entrega al servicio por systemd. La protección ligada al host no resiste el robo conjunto del disco y el secreto de máquina, ni el control de root o del proceso autorizado. Cifrar disco y copias. La restauración de una base antigua puede reactivar permisos o códigos.

Un código de usuario interceptado requiere además un navegador autorizado y el TOTP configurado. Para usuarios sin TOTP, el robo combinado de cookie y código permite tomar la cuenta. Verificar al destinatario por un canal independiente. El límite de intentos por IP se reinicia al reiniciar el proceso. Los avisos en el panel pueden pasar inadvertidos si el titular no vuelve a entrar o si un intruso los marca leídos.
