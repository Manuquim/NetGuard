# NetGuard 0.3 · 13 de diciembre de 2026
Actualización del proyecto original de Mejora + harness sin regenerar ni importar secretos. Especificación NG-003. Stack estándar y SQLite. Se preservó el hash de la cuenta local al reiniciar. Sin conexión al servidor remoto.

19 pruebas correctas con NG_LOCAL_TEST=1 en Windows. Detección del PID y puerto de una escucha temporal real en loopback. Inventarios Linux simulados con adaptador de comandos controlado, redes Incus y Docker, publicaciones IPv6, detección de destino UFW incorrecto, cambios de IP, aislamiento de muestras y modos, simulador, exclusiones y autenticación. node --check frontend/app.js correcto.

En navegador aislado se comprobó alta, login, las once vistas, protección de 22, cálculo para 443, selección de Windows con sockets reales y cierre de sesión. El detalle se verificó por prueba HTTP. La cuenta, los datos de pruebas y el proceso temporal se retiraron. El endpoint de la copia local en 8940 confirma cuenta preexistente. No hubo llamadas de pago.

Riesgo alto. security_check.py sigue bloqueado por controles pendientes, responsable y evidencias. No existe certificación ASVS. Pendientes revisión independiente, pruebas reales en Debian con systemd, Incus y Docker, semántica de cgroupv2 y excepciones de transporte, supervisión de procesos y pruebas de extremo a extremo de política y caducidad en Linux. El agente privilegiado es experimental y permanece sin instalar. No exponer a redes externas.
