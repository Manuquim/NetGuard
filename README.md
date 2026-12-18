# NetGuard 0.6.0-rc1 · instalación administrada

**[Guía del servidor y los clientes](02-DOCS/instalacion-06.md)**. Rama en revisión. Usar solo en laboratorio. El instalador administrado es `scripts/install-server.sh`. El cliente de escritorio es `client/install.py` o la aplicación web instalable por HTTPS. El cliente nunca inicializa usuarios.

---

## Referencia histórica de la versión 0.3

Las instrucciones siguientes son del modo anterior de demostración o de usuario único. No deben combinarse con el servidor administrado.

# NetGuard · 0.3 de laboratorio

[Instalación por método · Windows, SSH, GitHub y ZIP](INSTALACION.md)

[Guía de utilidades y conocimientos de NetGuard](02-DOCS/wiki/netguard.md) · Módulos, diagnóstico, decisiones y pruebas.

Panel modular en español para Windows local y un futuro servidor Debian o Ubuntu con Docker Engine local. No desplegado. Empieza en observación. El panel se sirve únicamente en http://127.0.0.1:8940 y requiere usuario y contraseña. No publicar el puerto.

## Demo en Windows
Con Python 3.12+ y PowerShell 7, desde esta carpeta:

~~~powershell
./scripts/start.ps1
~~~

Abre http://127.0.0.1:8940 y crea la cuenta local en el primer acceso desde un PC de confianza. Cualquier usuario local podría registrarse antes de ti. La demo conserva el hash en .runtime/demo-admin.json, excluido del ZIP. Usa una contraseña exclusiva de 15 a 128 caracteres. En una actualización conserva .runtime y usa tu cuenta. Para parar usa ./scripts/stop.ps1 en PowerShell 7. El reinicio cierra la sesión. No distribuir .runtime ni .venv.

### Recorrido de prueba
1. Laboratorio muestra un escenario sintético de Debian. En Auditoría revisa el destino UFW que ha cambiado y las publicaciones generales Docker. Consulta Incus y sus redes. El escenario no reproduce el servidor real.
2. En Conexiones selecciona Nueva simulación. Entrada TCP 22 muestra la excepción de administración. La entrada 443 muestra coincidencias y escuchas posibles. En el laboratorio la marca de 5 minutos es simulada.
3. Selecciona Windows para observar el propio PC mediante netstat, tasklist y Get-NetIPAddress. Solo hay simulación. No hay acceso de escritura al cortafuegos de Windows. La muestra incluye conexiones de la propia interfaz. Los módulos de Linux quedan sin datos en este modo.
4. Filtra por aplicación, dirección o interfaz y consulta el detalle de una muestra en Histórico. La asignación de interfaz deriva de la IP local y la clasificación de red del nombre. Dirección TCP estimada, sin atribución fiable de tráfico UDP. Un socket no mide bytes. El simulador cruza puertos de destino por dirección de paquete, sin modelar NAT ni el orden de todas las reglas.
5. La vista Accesos incluye inicios y cierres, fallos, simulaciones y acciones. La IA usa únicamente los cuatro recuentos del origen elegido bajo confirmación. Desactivada sin clave.

### Retención y privacidad
El panel visible consulta cada 5 segundos. SQLite registra como máximo una muestra cada 10 segundos por origen durante la consulta. Se conservan 360 muestras por origen con hasta 250 sockets de detalle (proceso, entorno, protocolo y extremos), más 1000 eventos de acceso y operaciones. Los cambios de IP se comparan entre muestras, incluidas direcciones temporales. No se registra el contenido de los paquetes. No es un recolector continuo desatendido. El inventario de interfaces Windows se renueva hasta cada 30 segundos. Los datos se almacenan sin cifrado propio en .runtime/history.sqlite3 en Windows o /var/lib/netguard/history.sqlite3 en Linux. Restringir el acceso al directorio. No se envían estos archivos al proveedor de IA. La cuenta y el histórico están excluidos de la distribución.

## Linux de pruebas (sin validar en Debian)

Requisitos: Python 3.12+, systemd, iproute2 con ss --cgroup, nftables, util-linux, cgroups v2 y opcionalmente Docker Engine local rootful. El usuario root del agente debe ver Docker con su CLI local. No se instala ningún paquete automáticamente. Revisar código y unidades antes de instalar. Usar una VM desechable y consola alternativa. No usar en producción.

1. Desde el árbol extraído en Ubuntu, ejecutar sudo bash scripts/install.sh. Crea la cuenta netguard y directorios nuevos, instala en /opt/netguard y arranca ambos servicios sin habilitar arranque automático. Rechaza destinos existentes.
2. Durante la instalación en Linux, el administrador crea la cuenta desde la consola. El hash se guarda en /etc/netguard/admin.json con permisos 0600 y se lee mediante LoadCredential de systemd. Desde el cliente usar ssh -N -L 127.0.0.1:8941:127.0.0.1:8940 usuario@servidor y abrir http://127.0.0.1:8941. El modo servidor exige ese origen. El alta web está deshabilitada en este modo.
3. Para iniciar y parar: sudo systemctl start netguard-web y sudo systemctl stop netguard-web netguard-agent. Registros con sudo journalctl -u netguard-agent -u netguard-web. Retirar antes cualquier bloqueo.
4. Solo en laboratorio, después de verificar SSH, consola y compatibilidad, usar sudo systemctl edit netguard-agent con este contenido:

~~~ini
[Service]
Environment=NG_ENFORCE=1
~~~

Reiniciar con sudo systemctl restart netguard-agent netguard-web. Para volver a observación, retirar la regla, cambiar 1 por 0 y reiniciar ambos. No usar con SSH en puerto distinto de 22 sin acceso de recuperación.

## Sesión
Un administrador y una sesión simultánea. Un nuevo inicio invalida el anterior. Tras 5 fallos en 60 segundos se limita el acceso. El sondeo automático no renueva la sesión. Caducidad de 15 minutos sin actividad y máxima de 8 horas. El token solo vive en memoria. Recargar pide identificarse de nuevo. Salir revoca la sesión en el servidor. No hay recuperación por correo ni segundo factor. Mantener el panel en loopback.
## Qué filtra

- Una regla simultánea, cinco minutos, con retirada anticipada. nft valida y aplica una transacción en su propia tabla inet ng_guard_v1. El conjunto de protocolos caduca en el kernel incluso si el agente se detiene. Una tabla residual puede impedir nuevas reglas tras reiniciar. Consultar operaciones antes de actuar.
- Entrada significa paquetes hacia el servidor o contenedor. Salida significa paquetes emitidos, incluidas respuestas. La IP siempre es remota. El puerto siempre es de destino. Las condiciones se combinan con Y. Se excluyen loopback, tailscale0, TCP 22/8940/8941 y UDP 41641 en ambos extremos, lo que deja una excepción amplia. No cubre otros protocolos ni garantiza aislamiento total.
- «Linux» actúa sobre INPUT/OUTPUT del host, no sobre FORWARD de Docker. En un contenedor se usa su espacio de red y puerto interno. Quienes compartan ese espacio también se verán afectados. No usar para redes compartidas. Docker Desktop, rootless y hosts remotos sin validar.
- «Aplicación» significa una unidad directa de system.slice detectada en sockets, no un PID ni cualquier ejecutable. Depende de socket cgroupv2 y del socket que identifique el kernel. No se garantiza cobertura al reiniciar servicios. Si el ámbito dice Linux la regla afecta a todo el host. Nunca se amplía automáticamente una regla de servicio fallida.
- Muestreo cada cinco segundos, hasta 2000 filas, con histórico acotado. TCP se estima por puerto en escucha. Los contadores son sockets observados, no volumen de tráfico. UDP no se clasifica automáticamente. Escucha no demuestra exposición externa.

## IA exclusivamente por API
Opcional. En /etc/netguard/panel.env, protegido por root, añadir OPENAI_API_KEY y opcionalmente OPENAI_MODEL (por defecto gpt-4.1-mini). Reiniciar netguard-web. Al confirmar se envían a OpenAI Responses cuatro recuentos de la muestra, sin IP ni nombres, con store=false. Puede generar costes y el proveedor aplica sus políticas de retención. Una consulta por minuto. No hay IA local ni ejecución de propuestas. .env.example solo documenta variables.

## Pruebas y estado
Desde la raíz, python -m unittest discover -s tests, node --check frontend/app.js y python scripts/security_check.py. En Ubuntu de laboratorio con unshare habilitado, veth, curl y nft: bash tests/traffic.sh. Consulte [evidencias](02-DOCS/validacion.md) y [recuperación](02-DOCS/wiki/security/operations.md). Pendientes multiserver, reglas persistentes, integración Docker real y revisión de seguridad.

## Estado de 0.3
Ver [validación Windows](02-DOCS/validacion-03.md). Versión experimental. La activación en Linux requiere comprobar la configuración concreta, el acceso alternativo, el puerto SSH real y las rutas de Tailscale. Las excepciones por nombre y puerto no garantizan continuidad de todas las rutas o servicios.

## Seguridad en CI

[Controles y reproducción](security/evidencias.md) · [Matriz de verificación](02-DOCS/wiki/security/asvs-matrix.md). Security / security-gate revisa el código en un entorno aislado. Consultar el resultado del SHA concreto. Un resultado técnico correcto no sustituye la aprobación humana del PR ni autoriza despliegues.
