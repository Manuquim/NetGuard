# Verificación ASVS

Estado [PENDIENTE]. Objetivo ASVS 5.0.0 L3 para los requisitos aplicables.

Descargar la lista oficial versionada de ASVS y evaluar sus requisitos para esta aplicación. Registrar también los requisitos de niveles inferiores incluidos por el objetivo. No inventar identificadores ni declarar cobertura completa con la matriz Top 10.

| Requisito ASVS versionado | Aplicabilidad y motivo | Implementación | Prueba y resultado | Revisor y fecha |
| --- | --- | --- | --- | --- |
| [PENDIENTE] | [PENDIENTE] | [PENDIENTE] | [PENDIENTE] | [PENDIENTE] |

Usar identificadores como v5.0.0-capítulo.sección.requisito. Vincular evidencias al código o commit revisado. Las excepciones requieren justificación, responsable y revisión humana.
## Evaluación inicial por superficie
| Área | Evidencia preliminar | Pendiente |
|---|---|---|
| Autenticación y acceso | test_auth | rotación, abuso, MFA y roles |
| Inyección y validación | test_reject, test_no_fallback | fuzzing y XSS en navegador |
| Protección de datos | test_privacy | TLS, registros y política del proveedor |
| Configuración y disponibilidad | tests/traffic.sh | agente root, fallos y recuperación |
| Integridad y dependencias | plan de seguridad | SBOM, auditoría CI y actualizaciones |
Sin asignación ni aprobación de requisitos individuales todavía.
