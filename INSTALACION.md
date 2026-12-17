# NetGuard 0.6.0-rc1 · instalación administrada

**[Guía del servidor y los clientes](02-DOCS/instalacion-06.md)**. Rama en revisión. Usar solo en laboratorio. El instalador administrado es `scripts/install-server.sh`. El cliente de escritorio es `client/install.py` o la aplicación web instalable por HTTPS. El cliente nunca inicializa usuarios.

---

## Referencia histórica de la versión 0.3

Las instrucciones siguientes son del modo anterior de demostración o de usuario único. No deben combinarse con el servidor administrado.

# Instalación de NetGuard 0.3

**Versión experimental.** El destino de esta guía es un entorno de pruebas. La revisión de seguridad y la validación en Debian con servicios reales siguen pendientes. La publicación del código no despliega nada. El instalador Linux crea un agente privilegiado. Antes de ejecutarlo, revisa el código, conserva acceso alternativo a la máquina y prepara una instantánea recuperable.

## Elegir método

| Objetivo | Método | Qué cambia |
|---|---|---|
| Probar el panel en otro Windows | A · Copia local | Solo se crea el entorno local y la cuenta de prueba. |
| Instalar desde otro PC sin dar al servidor acceso a GitHub | B · PC y SSH, recomendado | El PC envía un archivo con el código versionado al servidor. |
| Descargar en Linux con GitHub CLI ya autorizado | C · Clonación en el servidor | Queda una copia de Git en el servidor. |
| Descargar sin Git o elegir una etiqueta | D · ZIP o Release | Copia manual sin historial de Git. |

**Ruta recomendada:** B, comprobaciones previas, instalación común y verificación. Si solo quieres probar en Windows, termina al finalizar A. Los métodos B, C y D son alternativas. No ejecutes varias instalaciones.

## Preparación

Necesitas acceso a [Manuquim/NetGuard](https://github.com/Manuquim/NetGuard) con una cuenta autorizada. Un error 404 en el navegador también puede indicar que estás usando otra cuenta. Para clonar usa Git y GitHub CLI. Si ya tienes una sesión válida, omite el inicio de sesión.

~~~text
gh auth status
gh auth login --hostname github.com --web --git-protocol https
gh auth setup-git
~~~

Autentícate únicamente en equipos de confianza. Evita poner tokens en URLs o comandos. Para los métodos A y B abre PowerShell 7 en una carpeta nueva del PC y ejecuta una vez:

~~~powershell
gh repo clone Manuquim/NetGuard
Set-Location NetGuard
git rev-parse HEAD
~~~

Conserva el identificador de la revisión. Para repetir una prueba puedes usar una copia nueva y seleccionar una revisión conocida con `git switch --detach IDENTIFICADOR`. Referencia de [clonación con GitHub CLI](https://cli.github.com/manual/gh_repo_clone).

## A · Windows local

Requiere Python 3.12 o superior con el comando python disponible, PowerShell 7 y el puerto local 8940 libre.

~~~powershell
python --version
./scripts/start.ps1
~~~

Abre [el panel local](http://127.0.0.1:8940). En una copia nueva, crea el único administrador local desde un PC de confianza. Usa una contraseña exclusiva de 15 a 128 caracteres. Si ya hay cuenta, inicia sesión. Elige Laboratorio para datos ficticios o Windows para sockets del propio PC. En Windows las reglas solo se simulan.

Para detener la aplicación, desde la misma carpeta:

~~~powershell
./scripts/stop.ps1
~~~

## B · Desde otro ordenador a Linux por SSH

Utiliza PowerShell 7 en la raíz clonada y el cliente OpenSSH con scp. Si usas Tailscale, conecta ambos equipos a la red privada y utiliza el nombre o la IP verificada del servidor. Introduce usuario y servidor juntos, por ejemplo usuario@servidor. No escribas la contraseña en el comando.

~~~powershell
$destino = Read-Host "Usuario y servidor SSH"
$puerto = 22
ssh -p $puerto $destino 'hostname; whoami'
~~~

Comprueba la identidad del host por una vía independiente. Si aparece una advertencia de cambio de clave, detente y verifica la huella desde una consola de confianza. No desactives la comprobación. Tras verificar el destino, ejecuta:

~~~powershell
$rev = git rev-parse --short=12 HEAD
if ($LASTEXITCODE -ne 0) { throw "No se pudo identificar la revisión" }
$archivo = "netguard-$rev.tar.gz"
git archive --format=tar.gz --output="../$archivo" HEAD
if ($LASTEXITCODE -ne 0) { throw "Error al preparar el paquete" }
Get-FileHash "../$archivo" -Algorithm SHA256
$carpeta = ssh -p $puerto $destino 'mktemp -d netguard.XXXXXXXX'
if ($LASTEXITCODE -ne 0 -or $carpeta -notmatch '^netguard\.[a-zA-Z0-9]{8}$') { throw "Destino no válido" }
scp -P $puerto "../$archivo" "${destino}:$carpeta/"
if ($LASTEXITCODE -ne 0) { throw "Transferencia incompleta" }
Write-Host "Carpeta remota $carpeta"
ssh -p $puerto $destino "cd $carpeta && sha256sum $archivo"
~~~

Compara ambos SHA-256 sin distinguir mayúsculas. Si coinciden, abre la sesión interactiva:

~~~powershell
ssh -p $puerto $destino
~~~

En la terminal de Linux sustituye el nombre siguiente por el de la carpeta remota mostrada:

~~~bash
cd netguard.XXXXXXXX
tar -xzf netguard-*.tar.gz
ls scripts/install.sh
~~~

Sigue con las comprobaciones previas. Este método copia solo el contenido del commit. No incluye credenciales locales, históricos, entorno virtual ni cambios sin confirmar.

## C · Descargar directamente en Linux

Usa este método únicamente si el servidor ya tiene Git, GitHub CLI y acceso autorizado al repositorio privado. Desde una carpeta de trabajo nueva del usuario normal:

~~~bash
gh auth status
gh repo clone Manuquim/NetGuard
cd NetGuard
git rev-parse HEAD
~~~

Si falta acceso, usa B. No copies credenciales personales de GitHub al servidor. Continúa con las comprobaciones.

## D · ZIP del navegador o versión publicada

1. Inicia sesión en GitHub. Abre el repositorio y selecciona la rama o etiqueta deseada. Usa **Code → Download ZIP**. Para una versión etiquetada, si existe, usa **Releases → Source code (zip)**. No se presupone que haya una Release publicada.
2. En Windows extrae el ZIP en una carpeta nueva y abre la raíz que contiene backend, frontend y scripts. Desde ahí puedes seguir A.
3. Para Linux, verifica el destino como en B y copia el ZIP original a una carpeta remota nueva. Ejemplo en PowerShell, con las variables de B ya definidas:

~~~powershell
$zip = Read-Host "Ruta completa del ZIP"
Get-FileHash -LiteralPath $zip -Algorithm SHA256
$carpeta = ssh -p $puerto $destino 'mktemp -d netguard.XXXXXXXX'
if ($LASTEXITCODE -ne 0 -or $carpeta -notmatch '^netguard\.[a-zA-Z0-9]{8}$') { throw "Destino no válido" }
scp -P $puerto $zip "${destino}:$carpeta/netguard.zip"
if ($LASTEXITCODE -ne 0) { throw "Transferencia incompleta" }
Write-Host "Carpeta remota $carpeta"
ssh -p $puerto $destino "cd $carpeta && sha256sum netguard.zip"
~~~

Si el hash coincide, entra por SSH, cambia a esa carpeta remota y extrae el ZIP de GitHub:

~~~bash
python3 -m zipfile -e netguard.zip extraido
cd extraido/NetGuard-*
ls scripts/install.sh
~~~

Si el archivo tiene otro nombre de raíz, entra en la carpeta que contiene scripts/install.sh. La suma comprueba la transferencia. La autenticidad depende de la procedencia de la descarga.

## Linux · Comprobaciones previas sin instalación

Desde la raíz del código en una máquina de laboratorio con systemd:

~~~bash
cat /etc/os-release
python3 --version
systemctl --version
stat -fc %T /sys/fs/cgroup
command -v python3 ss ip nsenter systemctl
ls -l /usr/sbin/nft
ss -Hlt 'sport = :8940'
ss -Hant --cgroup | head -3
getent passwd netguard
getent group netguard
ls -ld /opt/netguard /etc/netguard /var/lib/netguard /etc/systemd/system/netguard-*.service
bash -n scripts/install.sh
python3 -B -m unittest discover -s tests -v
~~~

Comprueba Python 3.12+, systemd con LoadCredential, cgroup2fs, iproute2, util-linux y nftables. Docker Engine local, Incus y UFW son opcionales para sus respectivos inventarios. Las herramientas de Windows no están disponibles en Linux. Una salida vacía para el puerto es esperable. En una instalación nueva no debe haber usuario, grupo ni rutas anteriores. Si existen, no sobrescribas nada. Los errores de ls por rutas inexistentes son normales en una máquina nueva.

**Punto de parada:** comprueba el resultado de Security / security-gate en el commit elegido. Para reproducirlo, usa una copia Git con historial y las [herramientas aisladas](security/evidencias.md) en el equipo de revisión. Un ZIP carece del historial necesario. Sigue pendiente la aprobación humana y de despliegue. No instalar en producción. Si solo has autorizado diagnóstico, detente aquí. El resto describe el procedimiento previsto para una máquina de pruebas autorizada y recuperable.

## Instalación común en Linux de laboratorio

Revisa scripts/install.sh, los dos servicios y el código del agente. No ejecutes el instalador sobre una instalación anterior. Solo con autorización para modificar esa máquina:

~~~bash
sudo bash scripts/install.sh
~~~

El instalador crea la cuenta de sistema netguard, copia el código en /opt/netguard, configura /etc/netguard y registra dos unidades de systemd. Solicita un administrador propio del panel y una contraseña nueva. No reutilices la contraseña SSH. El panel arranca en observación con NG_ENFORCE=0. No se activa el arranque automático ni se cambian reglas por instalarlo. El agente corre como root. No habilites bloqueos en esta fase.

## Verificar y acceder

En Linux:

~~~bash
systemctl is-active netguard-agent netguard-web
ss -Hlnt 'sport = :8940'
sudo journalctl -u netguard-agent -u netguard-web -n 30 --no-pager
~~~

Deben estar activos ambos servicios. El panel debe escuchar solo en 127.0.0.1:8940. Desde otra ventana de PowerShell en el PC cliente define de nuevo el destino y abre el túnel:

~~~powershell
$destino = Read-Host "Usuario y servidor SSH"
$puerto = 22
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8941:127.0.0.1:8940 -p $puerto $destino
~~~

Deja la ventana abierta y entra en [el panel del servidor por el túnel](http://127.0.0.1:8941). Usa la cuenta creada en Linux. Verifica **LINUX · OBSERVACIÓN** y el nombre del servidor. Si ves Laboratorio o Windows, estás en la copia del PC. No abras puertos del router. Cierra el túnel con Ctrl+C. Esto no detiene los servicios.

## Parada, recuperación y cambios de versión

~~~bash
sudo systemctl stop netguard-web netguard-agent
sudo systemctl start netguard-web
~~~

La primera línea detiene los servicios y la segunda permite arrancarlos cuando corresponda. Si falla el alta o el inicio, revisa los registros y la cuenta creada antes de reintentar. No borres directorios a ciegas. El instalador puede dejar una instalación parcial. Para una reversión completa utiliza la instantánea preparada antes de la prueba.

Los ficheros privados de Linux están en /etc/netguard y /var/lib/netguard. La copia de Windows guarda su configuración en .runtime. Mantén las copias de seguridad fuera del repositorio. Descargar una revisión nueva no actualiza la copia instalada en /opt/netguard. Esta versión no dispone de deploy.ps1, update.sh ni un desinstalador automático.

Consulta también [las utilidades y limitaciones](02-DOCS/wiki/netguard.md), [la operación segura](02-DOCS/wiki/security/operations.md) y [las pruebas realizadas](02-DOCS/validacion-03.md).
