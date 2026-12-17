# Operación y recuperación de NetGuard 0.6.0-rc1

Aplica a la instalación administrada con scripts/install-server.sh. Responsable de custodia y autorización: @Manuquim. Registrar hora, operador, motivo, versión y resultado en el expediente privado. Nunca adjuntar contraseñas, semillas, códigos, cookies, bases ni inventarios a una incidencia pública.

## Elegir el procedimiento

| Situación | Acción |
|---|---|
| Cambió el navegador y hay otro aprobado | Iniciar sesión en el nuevo y cotejar la referencia por una segunda vía. Aprobar desde el perfil autorizado. Revocar después el anterior. |
| Usuario ordinario sin acceso | Un administrador verifica la identidad y revisa permisos y dispositivos. Si perdió los factores, documentar las concesiones, retirar la cuenta con autorización y emitir una invitación nueva. Revisar el impacto sobre el historial antes de eliminar. |
| Otro administrador sin factores | Interviene el fundador. Revisar también sus invitaciones pendientes antes de sustituir la cuenta. |
| Fundador sin contraseña, TOTP o navegador aprobado | Seguir la recuperación por consola con un código. También sirve si caducó la vinculación inicial. |
| Base ausente, códigos agotados o equipo comprometido | Aislar el sistema y seguir el apartado de contingencia. No ejecutar init ni modificar la base a mano. |

El archivo admin.json y el programa access.py corresponden al panel histórico. No restablecen la identidad administrada. No ejecutar accounts.py contra members.db para alterar perfiles.

## Recuperar al fundador

1. Confirmar autorización e identidad por una vía independiente. Utilizar una consola privada de confianza sin grabación. Comprobar fecha y sincronización. Tener preparados el nombre exacto del fundador, un código de recuperación sin usar, un autenticador y acceso al sitio HTTPS desde un navegador seguro. El código de vinculación inicial no es un código de recuperación.
2. Verificar la revisión instalada y que se está operando sobre el servidor correcto. Si la base falta, tiene permisos inesperados o el inventario remoto ha cambiado, detenerse e investigar. La recuperación otorga al fundador acceso a todos los nodos configurados en ese momento.

~~~bash
sudo systemctl status netguard-web netguard-agent --no-pager
sudo stat -c '%U %G %a %n' /var/lib/netguard/members.db
sudo -u netguard test -r /var/lib/netguard/members.db
timedatectl status
~~~

3. En una instalación limpia se espera propietario netguard y modo 600. Mantener una copia cifrada coherente y acceso de emergencia. En recuperación ordinaria se puede mantener el panel activo. Si se detiene por incidente, se interrumpen todas las sesiones en memoria, también las de otros usuarios. No detener el agente a ciegas si hay reglas temporales activas.
4. Ejecutar únicamente en la consola autorizada. No pasar secretos por argumentos, variables o tuberías.

~~~bash
sudo -u netguard python3 -EsB /opt/netguard/backend/membership.py recover
~~~

5. Introducir el código, el nombre original y dos veces la contraseña nueva y exclusiva de 15 a 128 caracteres. Registrar la nueva semilla TOTP SHA1 de seis cifras y periodo de 30 segundos. Confirmar el código actual. Guardar la nueva vinculación y los ocho códigos de recuperación en ubicaciones protegidas y separadas. Un error antes de confirmar la transacción conserva las credenciales anteriores. Si se interrumpe la consola después de confirmar, no asumir que el lote antiguo sigue vigente.
6. Si se detuvo el panel y el host ya es fiable, arrancar netguard-web y verificar el proxy. Entrar por HTTPS con la nueva contraseña, un TOTP actual y la vinculación del fundador en «Invitación o primer dispositivo» antes de 30 minutos. No introducirla en el campo de invitación. Si caduca sin vincular un navegador, repetir con un código del lote nuevo.

### Qué cambia al recuperar

- La transacción sustituye el perfil del fundador conservando el nombre. Cambia la versión de sus credenciales, invalida sus sesiones anteriores en la siguiente autorización y elimina sus dispositivos.
- Se anulan **todas las invitaciones abiertas**, incluso las emitidas por otros administradores, la vinculación anterior y **todo el lote previo** de códigos. Coordinar nuevas invitaciones tras verificar los destinatarios.
- Las demás cuentas y dispositivos permanecen. Si el servicio se mantiene activo, sus sesiones pueden seguir vigentes. Evaluar por separado si procede revocarlas.

### Verificación posterior

Comprobar el rol de fundador en Administración, las asignaciones, los navegadores autorizados y el inventario de un nodo conocido. Verificar que la sesión anterior queda rechazada y que un usuario ordinario conserva solo sus permisos. No consumir un código nuevo como prueba. Ante error, comprobar reloj, permisos, proxy, servicios y registros restringidos. No restaurar automáticamente una copia por un error de acceso.

## Contingencia, copias y reversión

- Ante sospecha de intrusión, bloquear el ingreso al panel por una vía administrativa segura y preservar evidencia. Si no se confía en el host, trabajar desde un equipo limpio. Rotar factores, certificados y secretos externos afectados. Una recuperación del fundador por sí sola no corrige un compromiso del sistema.
- Para una copia coherente, coordinar una pausa de escrituras y detener los servicios que escriben los datos incluidos. Guardar cifrados /var/lib/netguard con bases y archivos auxiliares de SQLite, /etc/netguard, el inventario remoto opcional, configuración del proxy, material de confianza y la revisión instalada. Custodiar por separado claves de descifrado y códigos. Verificar integridad y restauración en una instancia aislada antes de confiar en esa copia.
- Si faltan todos los códigos y no queda acceso, no existe un restablecimiento web del fundador. Escalar al responsable y restaurar solo una copia fiable con su material de recuperación correspondiente. Si no existe, planificar una reconstrucción autorizada en otro destino. Una restauración antigua puede reactivar dispositivos, invitaciones o códigos. Rotar credenciales y reconciliar permisos y revocaciones antes de reconectar.
- Mantener consola independiente para incidentes de red. Volver a observación y comprobar reglas temporales en el espacio de red correcto. Nunca vaciar reglas de Docker, Incus, UFW o Tailscale ni borrar tablas por nombre sin verificar propiedad. Revertir código en una rama revisada y comprobar compatibilidad de datos antes de cambiar versión.
- El temporizador netguard-check.timer consulta metadatos. Verificar la última ejecución de netguard-check.service y la revisión candidata antes de aprobar cualquier actualización. Las alertas externas y la restauración completa desde copia siguen pendientes de ensayo.

## Evidencia y límites

En Debian 13.8 desechable se ensayó la recuperación por consola con credenciales efímeras y dos VM. Se rechazaron sesión, credenciales y código previos, se vinculó de nuevo al fundador y se conservó el lector. En otro ensayo se [reinició el sistema completo](../../instalacion-06.md). La regresión test_recovery_scope_and_failed_attempt verifica además el nombre incorrecto, la rotación del lote, las invitaciones y la sesión del lector. No confundir recuperación de cuenta con recuperación de disco o de la autoridad certificadora.
