# Selección del stack por proyecto

Versión del procedimiento: 1.0.0. Fecha: 2026-11-02.
Origen: evaluación de la transcripción aportada por el usuario y acuerdo de incorporarla a proyectos futuros.

## Momento de aplicación
Al iniciar un proyecto, antes de implementar funcionalidades. Recoger requisitos, ejecutar el onboarding de RSC para ese proyecto y completar la decisión antes de ratificar su constitución. Si ya hay tecnología elegida, evaluar si es suficiente; no forzar una migración.

## Requisitos que revisar
- Producto: web pública, aplicación privada, móvil, escritorio, datos o automatización.
- Usuarios, volumen esperado, disponibilidad y accesibilidad.
- SEO, funcionamiento sin conexión e integración con dispositivos.
- Datos, permisos, privacidad, residencia y copias de seguridad.
- Pagos, suscripciones y otros servicios necesarios.
- Procesos en segundo plano, duración de tareas y necesidades de tiempo real.
- Presupuesto total, conocimientos del equipo y responsabilidad de mantenimiento.
- Despliegue, observabilidad, recuperación y posibilidad de cambiar de proveedor.
Usar respuestas ya disponibles; preguntar solo por incertidumbres relevantes. No inventar decisiones de onboarding.

## Catálogo inicial: candidatos, no reglas automáticas
| Necesidad | Candidatos | Comprobar antes de elegir |
| --- | --- | --- |
| Contenido y web pública | Astro | Interactividad, renderizado y mantenimiento; no promete posiciones en Google. |
| Aplicación web | Next.js | SEO real, límites del backend integrado y necesidad de API independiente; valorar alternativas según requisitos. |
| Aplicación móvil | Flutter o React Native; nativo cuando se justifique | Integraciones, experiencia del equipo y pruebas por plataforma; considerar web/PWA si basta. |
| Datos de negocio multiusuario | PostgreSQL | Operación propia o gestionada, conexiones, permisos, copias y restauración. |
| Herramienta local pequeña | SQLite o archivos, si procede | Concurrencia, volumen, sincronización y persistencia. |
| Pagos | Stripe como candidato | Países, métodos, comisiones vigentes, webhooks, duplicados y conciliación; no asumir mejor conversión. |
| Datos y automatización | Python | Bibliotecas, empaquetado, ejecución y mantenimiento. |
| Escritorio | Tauri o Electron | Integración con el sistema, firma, actualizaciones y pruebas entre plataformas; no asumir superioridad automática. |
| Hosting | Vercel, Railway, Hetzner u otro proveedor adecuado | Coste total, límites, requisitos comerciales, operación, seguridad y disponibilidad. |

La familiaridad del agente con una tecnología es un criterio secundario. Revisar documentación oficial correspondiente a las versiones elegidas. No fijar precios o límites desde una transcripción ni instalar todo el catálogo de habilidades.

## Resultado exigido
Crear `02-DOCS/wiki/decisions/stack.md` y enlazarlo desde el índice. Incluir:
1. Fecha y estado de la decisión (propuesta o aceptada).
2. Requisitos, restricciones y supuestos relevantes.
3. Tecnologías y versiones elegidas, con referencias oficiales.
4. Alternativas consideradas y motivos para descartarlas.
5. Responsabilidades de backend/frontend y ubicación del código.
6. Hosting, datos, costes estimados con fecha y operación prevista.
7. Pruebas, copias, restauración y riesgos pendientes pertinentes.
8. Condiciones que justificarían revisar la decisión.

Transferir las decisiones aceptadas a la constitución mediante el flujo de RSC. Configurar solo habilidades e integraciones necesarias y comprobar el resultado. El tipo, alcance y asistentes se deciden por proyecto: el perfil de esta carpeta no es una plantilla universal.

## Portabilidad
Copiar este documento al nuevo proyecto; las instrucciones de entrada deben referirse a su copia local. No depender de esta ruta de Windows una vez creado el proyecto. No clonar el estado interno de RSC, permisos, secretos o memoria de sesión.
