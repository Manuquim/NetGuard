# NetGuard 0.6.0-rc1

Criterios previos. Una sola creación local del fundador. Invitaciones de un uso con caducidad. TOTP en administración y opcional para usuarios. Autorizar y retirar cada navegador. Permisos efectivos por servidor y operación. Recuperación con códigos independientes de un uso. Acceso HTTPS por navegador o aplicación de escritorio sin copiar secretos de servidor. Detectar actualizaciones sin aplicarlas. Publicación de prueba independiente de main y revisión antes del despliegue.

## Qué instalar en cada lado

| Destino | Componentes | Estado privado |
|---|---|---|
| Servidor Debian 13 de laboratorio | Agente, aplicación Python, panel estático, Equipo Watt, systemd y proxy HTTPS | Cuentas, sesiones, TOTP, aprobaciones e histórico |
| Ordenador cliente | Navegador o aplicación web instalada. Lanzador opcional | Cookie de dispositivo por perfil y preferencias de menú. Token de sesión en memoria |

No copiar el repositorio al cliente para trabajar. No ejecutar el instalador del servidor, scripts/start.ps1 ni scripts/install.sh en los clientes. El último es histórico y monousuario. El instalador nuevo rechaza destinos existentes. Conservar copias protegidas antes de cualquier migración.

## Primer servidor de pruebas

1. Revisar la rama feat/0.6.0-instalacion en GitHub. Descargar el código del commit revisado y verificar su identificador antes de dar permisos de administrador. Usar un sistema de pruebas limpio con Python 3.11 o posterior, systemd, util-linux, iproute2, nftables, Bash y reloj sincronizado. Preparar previamente un nombre DNS con HTTPS válido para el laboratorio.
   Ejecutar primero como usuario normal:

   ```bash
   bash scripts/install-server.sh --check
   ```

   Devuelve 0 si los comandos y Python están disponibles, 2 si hay requisitos pendientes. No instala nada. El diagnóstico no verifica DNS, HTTPS, reloj ni configuración del proxy.

2. En la consola privada del servidor, desde la raíz de la revisión, ejecutar `sudo bash scripts/install-server.sh`. Cuando falta algún comando, el asistente agrupa las ausencias por paquete. Solo en Debian y Ubuntu con APT y tras escribir **INSTALAR** en una terminal interactiva ejecuta la actualización de índices y la instalación de los paquetes requeridos sin recomendaciones ni eliminaciones. Cualquier otra respuesta cancela antes de ejecutar APT (salida 3). La entrada redirigida tampoco autoriza. Un error de APT detiene el alta (salida 4). Los paquetes que APT alcance a instalar se conservan. Tras corregir un error, repetir el diagnóstico. Python antiguo o incompleto requiere intervención manual. El proxy HTTPS se prepara por separado.

   Una vez verificados los comandos, el instalador crea la cuenta técnica netguard y solicita el nombre DNS sin puerto y las credenciales del fundador. La contraseña debe tener entre 15 y 128 caracteres. Registrar TOTP SHA1 de seis cifras con periodo de 30 segundos y demostrar su posesión. Guardar los ocho códigos de recuperación fuera del servidor, sin compartirlos. No registrar la consola.
3. El servidor escucha en 127.0.0.1:8950, en observación. Revisar con `systemctl status netguard-web netguard-agent netguard-check.timer`. Si el arranque falla, conservar el estado y revisar journalctl. No forzar una segunda instalación. El agente mantiene NG_ENFORCE=0.
4. Adaptar [la plantilla de Caddy](../server/Caddyfile.example) en el mismo servidor. Sustituir panel.example.org por el DNS configurado. Caddy debe finalizar TLS, conservar Host y sobrescribir las cabeceras de origen e IP del cliente. Mantener el puerto interno fuera de Internet. Comprobar la configuración antes de activarla. El instalador no configura DNS, proxy, NAT ni cortafuegos. Para exposición pública revisar antes la limitación de solicitudes, la protección contra saturación, TLS, renovación, red de administración independiente y la revisión de seguridad. Referencias de Caddy sobre [proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy) y [HTTPS](https://caddyserver.com/docs/automatic-https).
5. Abrir la URL HTTPS. En «Invitación, vinculación o recuperación» introducir solo la vinculación inicial del fundador, válida 30 minutos, junto al usuario, contraseña y TOTP. A partir de ahí el navegador queda autorizado. Si el primer código caduca y no queda ningún navegador aprobado, usar la recuperación por consola.

Consultar el [procedimiento de recuperación y contingencia](wiki/security/operations.md) y las [limitaciones de autenticación](wiki/security/asvs-matrix.md) antes de aprobar esta versión.

## Otros clientes

- Abrir la URL HTTPS. En navegadores compatibles elegir Instalar aplicación. Alternativamente descargar únicamente [client/install.py](../client/install.py), revisar y ejecutar con Python 3 sin elevación. Crea un acceso al sitio en el menú Inicio de Windows, escritorio de macOS o aplicaciones de Linux. No instala Python ni un servicio. La instalación no concede acceso.
- En Administración elegir usuario, servidores y permisos. El inventario básico incluye conexiones, aplicaciones, interfaces y exposición de red. Energía, histórico, auditoría, certificados, prueba de ruta y operaciones de cortafuegos son adicionales. El fundador puede invitar otros administradores. Los demás administradores gestionan usuarios ordinarios. Todos los administradores requieren TOTP. Los usuarios lo tienen activado inicialmente salvo que se desmarque al invitarlos.
- Compartir el código por un canal privado. El destinatario crea su contraseña y, si corresponde, prepara su autenticador desde la sección de invitación, completa el código y pulsa Entrar. Usar el siguiente TOTP para iniciar sesión. La invitación caduca a los 30 minutos y se consume una vez.
- Cada navegador nuevo presenta una referencia tras validar las credenciales. Cotejarla con el usuario por otra vía antes de pulsar Aprobar. Volver a entrar con las credenciales propias. La autorización identifica el perfil por una cookie segura, no acredita físicamente el hardware. Borrar cookies requiere nueva aprobación. Retirar un dispositivo invalida todas las sesiones del usuario. La última aprobación del fundador está protegida.
- En la consola privada, para recuperar al fundador, ejecutar `sudo /opt/netguard/identity.sh recover`. Se requiere un código y el nombre del fundador. Rotar contraseña y TOTP, custodiar los códigos nuevos y volver a vincular el primer navegador. Se cancelan las invitaciones abiertas y las sesiones y dispositivos anteriores del fundador. Perder todos los códigos y accesos requiere restauración de una copia verificada.

## Operación y alcance

El temporizador consulta cada día los metadatos de la última release estable pública en GitHub. Administración muestra la última consulta correcta. Revisar fallos mediante journalctl -u netguard-check. La aprobación es manual. Descargar solo revisiones revisadas, probar en un clon desechable y preservar la copia anterior con su estado antes del cambio. No se descargan ni aplican actualizaciones de forma automática.

El instalador configura un servidor local. Como alternativa avanzada se admite un inventario remoto en /opt/netguard/remote.json con nodes y client del formato hub, creado por el administrador del sistema antes de inicializar la identidad. Requiere configuración manual de los nodos, Tailscale, mTLS y credenciales independientes. No cambiar el inventario de una instalación activa sin revisar todas las asignaciones. El instalador no automatiza este modo.

## Evidencias y pendientes

Rama de desarrollo sobre 22d67bd y el candidato local 0.5.5. Se conservó la capa de seguridad existente del proyecto. Se integró la lectura Apple de Equipo Watt mediante el catálogo de procesos de NetGuard con comando fijo y dos segundos de espera. Pruebas en tests/test_managed.py y tests/ui_managed.py. El ensayo HTTPS emplea certificado efímero, cabeceras de proxy simuladas, inventario de prueba y dos perfiles Chromium. La aprobación de producción requiere ensayo completo del instalador en Debian limpio, proxy real, plataformas de escritorio, revisión externa y humana. No exponer esta rama a Internet.

## Criterios de validación del instalador en Debian 13

Detectar todos los comandos ausentes y agrupar por paquete. Permitir diagnóstico sin privilegios. Antes de ejecutar APT mostrar el alcance y exigir consentimiento explícito en una terminal. Ante rechazo, entrada redirigida o error, detenerse sin dar de alta NetGuard. Comprobar de nuevo las dependencias, completar el alta y validar persistencia tras reiniciar la máquina, con identificador de arranque distinto, arranque automático, acceso HTTPS y conservación del fundador.

### Evidencia del ensayo de dependencias y reinicio · 17 de diciembre de 2026

Debian 13.8 mínimo, kernel 6.12.122+deb13-amd64, máquina virtual QEMU/KVM aislada. El instalador probado tiene SHA-256 `32ea4da92ca87242dbc0c7b92ed9a86417ee704e06247978aa69cb8792e8bdc4`. Los dos casos de tests/test_server_dependencies.py fallaban antes del cambio y pasaron después.

- Sin nft se identificó nftables. Rechazo explícito y respuesta enviada por tubería terminaron con código 3 sin alta. Una fuente inválida de APT produjo código 4 antes de crear NetGuard.
- Con autorización en terminal y medio local firmado de Debian se instalaron nftables 1.1.3-1, libnftables1 y libjansson4. El diagnóstico sin privilegios pasó. Se completó el alta del fundador con TOTP, vinculación y ocho códigos de recuperación. El acceso HTTPS al inventario real funcionó antes y después del reinicio completo.
- El identificador de arranque cambió de 9a873e64-33dd-4ae2-8903-a6b34ec00ad2 a 1c7dea22-5b96-4749-98a5-51b1fc8e96f4. Sin intervención manual quedaron activos netguard-agent, netguard-web, netguard-check.timer y el proxy de laboratorio. Se rechazó el token anterior. El fundador conservó su perfil y dispositivo y tuvo que autenticarse de nuevo. Se rechazó una segunda instalación sobre el destino.
- Tras completar los archivos de evidencias que faltaban en la primera copia del laboratorio, la suite completa ejecutó 101 pruebas, 99 correctas y dos específicas de Windows omitidas. Sin cambios en el código entre ambas ejecuciones.
- Se usó Caddy configurado aparte con CA privada y cliente HTTPS local. Se verificó el arranque del temporizador, no la descarga de actualizaciones. Quedan fuera del ensayo Ubuntu, exposición pública, equipos físicos y revisión independiente.

## Gestión de acceso en la versión administrada

Sincronizar los relojes. Después de cada alta, recuperación o cambio con TOTP, esperar al siguiente código antes de entrar. En **Cuenta** se consultan avisos y se cambia la contraseña con la actual. Usar una contraseña nueva de 15 a 128 caracteres, ausente del filtro local. Las sesiones anteriores dejan de ser válidas.

Para una contraseña olvidada, verificar la identidad fuera del panel. En Administración elegir **Iniciar recuperación** y entregar el código en privado. El fundador puede asistir también a administradores. El titular abre la pantalla de acceso en un navegador aprobado, escribe usuario, contraseña nueva, TOTP si corresponde y código de recuperación en el desplegable. Dispone de diez minutos y un uso. Un nuevo código sustituye al anterior. Se retiran los demás navegadores. El fundador usa exclusivamente la consola para recuperarse.
