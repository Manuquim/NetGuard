# Inicio, parada y aislamiento de dependencias

Versión: 1.0.0. Requisito explícito del usuario, 2026-11-02.

## Aplicación en cada proyecto
Antes de entregar una aplicación ejecutable, crear `scripts/start.ps1` y `scripts/stop.ps1` en Windows; añadir equivalentes para los sistemas soportados. Documentar comandos, requisitos, servicios, puertos y aislamiento en el README y el runbook de desarrollo. Crear scripts reales al definir el stack; no entregar plantillas vacías como funcionales.

## Inicio
- Usar rutas relativas a la raíz del proyecto y ejecutables del entorno aislado.
- Comprobar requisitos y dependencias; no instalar paquetes globales ni descargar dependencias silenciosamente al arrancar.
- Verificar disponibilidad de puertos antes de arrancar. Si pertenecen a otro servicio, informar y detener el arranque sin matar ese servicio.
- Arrancar los servicios necesarios y registrar PID, hora de creación, comando, directorio, puertos y pertenencia al proyecto en `.runtime/` (excluida de Git). No registrar secretos.
- Evitar instancias duplicadas; comprobar salud y comunicar URLs. Si el arranque falla a medias, limpiar solo los procesos propios creados por ese intento.

## Parada
- Detener TODOS los procesos del proyecto: backend, frontend, supervisores, watchers, workers y descendientes; cerrar sockets y liberar los puertos que ocupaban. Un puerto no es un proceso que pueda matarse por sí solo.
- Intentar cierre ordenado, esperar un plazo limitado y terminar forzosamente solo los procesos propios restantes cuando haga falta.
- Verificar identidad con PID y hora de creación y, cuando proceda, comando/directorio o grupo de procesos. Nunca confiar solo en un PID antiguo o en el número de puerto.
- Rastrear también descendientes; para procesos desacoplados, utilizar grupo/job object, contenedor o registro de identidad de cada servicio. Documentar el mecanismo específico del stack.
- No cerrar indiscriminadamente python, node o todos los puertos del equipo. No detener bases de datos o servicios compartidos que no haya creado el proyecto.
- Si falta el registro y no puede demostrarse pertenencia, informar de procesos/puertos pendientes en lugar de terminar procesos ajenos.
- Ser idempotente: repetir stop con todo parado debe funcionar. Solo borrar registros tras verificar cierre; devolver error y diagnóstico si queda algún servicio propio activo.

## Dependencias siempre aisladas
- Python: crear `.venv/` por proyecto o componente; usar su intérprete para instalar y ejecutar (`.venv/Scripts/python.exe -m pip`, uv o equivalente). No instalar en el Python global. Versionar manifiestos y lockfiles aplicables; excluir el entorno virtual de Git.
- Node.js: instalar localmente con el gestor acordado y lockfile, en `node_modules/`; ejecutar mediante scripts del proyecto. No instalar dependencias del proyecto con `npm install -g`. Una .venv no aísla Node.js.
- Otros stacks: utilizar su mecanismo local de dependencias y versiones; cuando necesiten aislamiento del runtime o sistema, usar entorno/contenedor dedicado y documentarlo.
- Separar la instalación de herramientas globales del equipo de las dependencias de la aplicación. Si una herramienta global es imprescindible, explicar por qué y obtener autorización específica; no instalarla como efecto lateral.

## Validación antes de entregar
1. Instalar desde los manifiestos en un entorno aislado limpio y registrar el resultado.
2. Ejecutar start y comprobar todos los servicios y puertos esperados.
3. Ejecutar start de nuevo y comprobar que no duplica procesos.
4. Ejecutar stop y verificar que no quedan procesos propios ni listeners en sus puertos.
5. Repetir stop y comprobar idempotencia.
6. Probar arranque fallido/puerto ocupado sin afectar al servicio ajeno y conservar evidencia.

Esta base no contiene una aplicación ejecutable: establece el contrato de implementación para los proyectos que se generen. No afirma haber creado ni probado scripts start/stop de una aplicación inexistente.
