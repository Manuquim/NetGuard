# Validación de identidad administrada · PR 2

Criterios fijados antes del cambio. Una contraseña común o divulgada debe rechazarse al crear, recuperar, cambiar o restablecer. El usuario cambia la suya con contraseña vigente y segundo factor si corresponde. El administrador solo inicia el restablecimiento de otra cuenta autorizada. El titular lo termina con un código de un uso, navegador aprobado y factor configurado. Los cambios invalidan las sesiones y generan avisos persistentes. Se notifican intentos sospechosos y cambios de factores. El paso TOTP vigente dura 30 segundos, se consume una vez y no admite pasos vecinos. Una copia aislada de SQLite no debe revelar semillas. Para migrar se conserva la identidad y se comprueba que la clave correcta sigue disponible. El fallo de custodia debe impedir el arranque.

## Evidencia del 18 de diciembre de 2026

Las pruebas previas reprodujeron la aceptación del paso de alta, el uso de pasos vecinos y la presencia de la semilla legible en SQLite. Tras el cambio, unittest discover -s tests -v registró 107 pruebas en Windows (91 correctas y 16 omitidas) y 110 en Debian 13.8 aislado (108 correctas y dos específicas de Windows omitidas).

En Debian se probó el instalador con APT local, el alta con credencial cifrada de systemd, la conexión HTTPS, el inventario, la migración de una semilla antigua simulada en la base de laboratorio, la recuperación, el reinicio del servicio y el rechazo del código usado. No se ensayó la restauración completa en otro host. La VM se retiró al terminar.

tests/ui_managed.py con Chromium y dos contextos comprobó invitación, aprobación, acceso limitado, avisos, cambio de contraseña, restablecimiento iniciado por el fundador y pérdida de acceso al retirar el navegador. Los avisos se consultan al entrar y cada 30 segundos, con hasta 50 por cuenta. Los fallos próximos se agrupan durante cinco minutos. No hay envío por correo.

Revisar junto a la matriz y al procedimiento de recuperación. Pendientes la revisión independiente externa y la decisión humana de integración.
