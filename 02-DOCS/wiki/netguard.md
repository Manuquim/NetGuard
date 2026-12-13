# NetGuard · Guía de utilidades y conocimientos

Actualización del 13 de diciembre de 2026 · versión 0.3 · [Índice](index.md)

Esta página reúne el funcionamiento del escáner, las decisiones que conviene conservar y los límites de las pruebas. El objetivo inicial es observar entradas y salidas de un servidor Debian con Docker, estimar el efecto de reglas por aplicación, IP y puerto y ampliar el panel mediante módulos. La gestión simultánea de varios servidores queda pendiente.

## Cómo retomar el trabajo

1. Abrir [el panel local](http://127.0.0.1:8940). Si está parado, ejecutar `./scripts/start.ps1` desde la raíz en PowerShell 7. Para detenerlo usar `./scripts/stop.ps1`. No ejecutar dos copias en el mismo puerto.
2. Iniciar sesión con la cuenta local existente. En una copia limpia se crea un administrador desde el primer acceso. La distribución excluye cuenta e histórico. Conservar la carpeta privada `.runtime` al actualizar.
3. Elegir **Windows** para inspeccionar el propio PC o **Laboratorio** para ensayar políticas con datos ficticios. El modo Linux requiere un agente instalado. A esta fecha el servidor real sigue sin NetGuard por indicación expresa del propietario.
4. Si el panel muestra datos inesperados, comprobar el origen y la hora de la última lectura. Una consulta fallida o sin permisos puede producir inventarios incompletos. No interpretar una lista vacía como prueba de ausencia de actividad.

## Menú lateral

El botón **Menú** de la esquina superior izquierda permite ocultar y volver a mostrar los módulos sin perder la vista ni los filtros. En escritorio la preferencia se guarda en el navegador. Con 900 píxeles de ancho o menos, el menú se abre sobre el panel y se cierra al elegir un módulo o pulsar fuera. Escape también lo cierra.

## Consulta por módulo

| Utilidad | Qué permite averiguar | Cómo interpretar el resultado |
|---|---|---|
| Resumen | Sockets entrantes, salientes, en escucha y sin clasificar. Gráfico de las últimas 60 muestras y avisos. | Las barras cuentan sockets, no bytes ni conexiones nuevas. Una misma conexión puede aparecer en varias muestras. |
| Conexiones | Buscar proceso, IP o puerto y filtrar por sentido e interfaz. | El sentido TCP se estima a partir de puertos en escucha. UDP queda sin clasificar. Una conexión breve puede pasar entre muestras. |
| Aplicaciones | Agrupar por nombre, PID, servicio y entorno. | El PID puede cambiar o reutilizarse. En Linux el ámbito de bloqueo depende del servicio o del espacio de red disponible. |
| Docker | Relacionar contenedor, redes y sockets. | Un puerto interno y su publicación en el host pueden ser distintos. Una red compartida impide atribuir un bloqueo a un único contenedor con seguridad. |
| Incus | Consultar instancias, estado, IP y redes del servicio local. | La existencia de tablas de Incus por sí sola no acredita qué instancias están activas. No hay bloqueo individual de instancias. |
| Interfaces | Comparar IP de LAN, Tailscale, puentes y loopback. | El nombre orienta la clasificación. La IP local no demuestra la ruta efectiva. Una dirección comodín puede representar varias interfaces. |
| Puertos | Separar escuchas TCP, enlaces UDP y publicaciones Docker. | 127.0.0.1 y ::1 son locales. 0.0.0.0 y :: son enlaces generales para sus respectivas familias. Revisar también IPv6. |
| Cortafuegos | Leer UFW y el conjunto de reglas nftables. | La vista no modifica reglas. El estado del servicio nftables no describe todas las reglas cargadas por otros programas. |
| Auditoría | Localizar destinos IPv4/IPv6 explícitos de reglas UFW no asignados, publicaciones generales Docker y cambios de IP entre muestras. | Las coincidencias son avisos para revisar. Las direcciones temporales y los cambios de red legítimos pueden generar avisos. |
| Histórico | Abrir el detalle de una muestra y comparar momentos. | Retención limitada y separada por origen. No reconstruye paquetes ni sustituye un registro forense. |
| Accesos | Consultar altas, inicios fallidos o correctos, cierres explícitos, simulaciones y acciones. | No contiene contraseñas. No es un registro inmutable ni identifica a varios administradores. |
| Simulador | Estimar el alcance de una combinación de aplicación, IP, protocolo y puerto antes de actuar. | Se basa en sockets visibles. No reproduce NAT, orden completo de reglas, conexiones futuras ni toda la topología. |
| Análisis por API | Pedir una explicación de cuatro recuentos con confirmación previa. | Opcional y con posible coste. No ejecuta reglas ni utiliza modelos locales. La prueba empleó una respuesta simulada. |

## Ejercicios reproducibles sin cambiar la red

- **Revisar una aplicación.** En Windows abrir Aplicaciones, elegir Ver y comprobar PID, extremos y sentido. Contrastar el puerto en Puertos. Si falta información, comprobar los permisos de lectura y la fecha de la muestra.
- **Detectar una regla antigua.** En Laboratorio abrir Auditoría y comparar el destino UFW de ejemplo con Interfaces. Antes de proponer una modificación comprobar si el destino es una IP secundaria, virtual o administrada por otro servicio.
- **Comprobar exclusiones.** En Laboratorio abrir Conexiones, Nueva simulación, Entrada, TCP, puerto 22 y Calcular impacto. Debe figurar la conexión protegida. Repetir con 443 para ver coincidencias y posibles escuchas. La marca de cinco minutos en Laboratorio es ficticia.
- **Revisar cambios.** Mantener el panel visible durante varias lecturas. Abrir Histórico y elegir Detalle. Comparar las IP con Interfaces y revisar Accesos. Cambiar de origen separa las muestras.

## Identidad y acceso

Verificar las claves SSH mediante una referencia fiable. Una IP o un nombre de red no identifican por sí solos al equipo. El servidor Linux requiere su propia cuenta de panel. Usar el túnel descrito en la [guía de instalación](../../INSTALACION.md). El historial privado de la infraestructura se conserva fuera del repositorio.

## Consultas de diagnóstico de solo lectura

Solo para una sesión autorizada en el servidor correcto. Estos comandos documentan las comprobaciones realizadas. No son un instalador. Revisar los resultados antes de compartirlos, pues pueden contener IP y nombres internos.

~~~bash
hostname
hostname -I
cat /etc/os-release
uname -r
python3 --version
free -h
df -h /
systemctl is-active ufw nftables docker
stat -fc %T /sys/fs/cgroup
docker version --format '{{.Server.Version}}'
docker info --format '{{.CgroupDriver}} / {{.CgroupVersion}}'
docker network ls
docker ps --format 'table {{.Names}}\t{{.Networks}}\t{{.Ports}}'
ss -Hantup --cgroup | awk '{n++; if (/cgroup:/) c++} END {print n, c+0}'
ss -Hlnt 'sport = :8940'
/usr/sbin/iptables --version
sudo /usr/sbin/ufw status verbose
sudo /usr/sbin/nft list tables
~~~

El orden de la salida de systemctl corresponde al de los servicios indicados. En Debian, una utilidad bajo /usr/sbin puede existir aunque el PATH del usuario no la muestre. No ejecutar comandos Linux directamente en PowerShell de Windows.

## Decisiones técnicas y límites

- **Separación.** Panel web sin privilegios y agente Linux por socket Unix. El agente privilegiado es experimental. No instalar en producción ni habilitar bloqueos sin revisión y autorización. Windows carece de operaciones de escritura sobre el cortafuegos.
- **Filtros.** IP remota, protocolo y puerto de destino se combinan con el ámbito. Entrada utiliza puerto local y salida puerto remoto. Un paquete de respuesta también tiene sentido. Linux distingue host, servicios directos de system.slice detectados y espacios de red Docker. No se filtra por cualquier ejecutable o PID.
- **Continuidad.** Una regla simultánea y temporal de cinco minutos. Se contemplan loopback, tailscale0, TCP 22, 8940 y 8941 y UDP 41641. Las exclusiones por puerto son amplias y no garantizan la continuidad de rutas personalizadas. Exigir consola de recuperación y ensayo de reversión antes de actuar.
- **Identidad.** Un administrador y una sesión simultánea. Contraseña entre 15 y 128 caracteres, PBKDF2-HMAC-SHA256 con 600 000 iteraciones y sal individual. Cinco fallos en un minuto limitan nuevos intentos. Caducidad de 15 minutos sin actividad y ocho horas como máximo. Al recargar se solicita acceso de nuevo. [Recuperación y rotación](security/operations.md).
- **Datos.** Sondeo visible cada cinco segundos y caché de interfaces Windows de hasta 30 segundos. Se muestran hasta 2000 sockets. SQLite conserva hasta 360 muestras por origen, separadas al menos diez segundos, con hasta 250 filas de detalle y un registro de actividad limitado a unos 1000 eventos. No equivale a vigilancia continua. El fichero contiene IP y procesos sin cifrado propio.
- **Privacidad.** La cuenta y la base de Windows permanecen en .runtime. La copia Linux prevista usa /etc/netguard y /var/lib/netguard. No enviar estas carpetas ni incorporarlas a un ZIP. OpenAI Responses recibe únicamente los cuatro recuentos tras aceptar, con store=false. No se incluyen IP, nombres ni reglas. No hay IA local.

## Dónde está implementado

| Ruta relativa a la raíz | Responsabilidad |
|---|---|
| backend/web.py y backend/access.py | API, autenticación, sesiones, escenario ficticio y análisis opcional |
| backend/inventory.py y backend/agent.py | Lecturas Windows y Linux, Docker, Incus, información de red y alertas |
| backend/impact.py y backend/policy.py | Estimación sobre muestras y generación de políticas temporales |
| backend/journal.py | Histórico, cambios de direcciones y eventos de acceso |
| frontend/index.html, app.js y style.css | Navegación, formularios, gráficos y vistas |
| scripts/ y tests/ | Arranque, parada, unidades experimentales, comprobaciones y pruebas |

## Evidencias y próximas verificaciones

- [0.1 · Observación y filtrado](../validacion.md). En WSL se verificaron bloqueos HTTP por IP y puerto en ambos sentidos y restauración en redes aisladas. La prueba con socket cgroupv2 y chrony.service falló. No extrapolar el resultado a Debian.
- [0.2 · Acceso](sdd/NG-002.md). Once pruebas correctas. Se separó la cuenta web de la autenticación SSH.
- [0.3 · Validación Windows](../validacion-03.md). Diecinueve pruebas correctas, incluida escucha real en loopback. Los adaptadores de Linux se ensayaron con datos controlados. La prueba de IA no consumió crédito.
- [Especificación inicial](sdd/NG-001.md) · [Especificación 0.3](sdd/NG-003.md) · [Decisión de arquitectura](decisions/stack.md) · [Manual del proyecto](../../README.md).
- Antes de desplegar, completar [amenazas](security/threat-model.md), [matriz ASVS](security/asvs-matrix.md), evidencias y revisión humana. Verificar Debian, systemd, Docker, Incus, compatibilidad de cgroups, transporte Tailscale, caducidad y recuperación. Pendientes MFA, administración multiservidor y pruebas reales de la API.
- Para reproducir las pruebas en Windows, desde la raíz con el entorno virtual ya preparado, ejecutar los siguientes comandos en PowerShell. La variable habilita el ensayo local de un socket temporal. El control de seguridad completo permanece pendiente.

~~~powershell
$env:NG_LOCAL_TEST = '1'
.venv/Scripts/python.exe -m unittest discover -s tests -v
Remove-Item Env:NG_LOCAL_TEST
node --check frontend/app.js
.venv/Scripts/python.exe scripts/security_check.py
~~~

## Mantenimiento de esta guía

Al modificar un módulo, actualizar aquí su uso y limitaciones, registrar la prueba en la evidencia de versión y enlazar la decisión cuando cambie la arquitectura. Separar hechos observados, datos ficticios, hipótesis y tareas pendientes. Conservar el historial de verificaciones anteriores. Nunca copiar contraseñas, tokens, claves privadas, volcados de conexiones ni inventarios completos de personas o equipos.
