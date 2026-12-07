# dev-tools

Esta carpeta contiene el pipeline de DevSecOps completo que existió en versiones anteriores del proyecto: Jenkins, SonarQube autoalojado y OWASP ZAP (DAST). Fue eliminada del repositorio en un commit anterior y se recuperó desde el historial de git para esta entrega.

## Estado actual

Jenkins, SonarQube autoalojado y OWASP ZAP no se ejecutan automáticamente. El pipeline activo es `.github/workflows/sonar.yml`, que corre en cada push o pull request a `main`: incluye análisis SAST con Bandit y Semgrep, análisis SonarCloud del backend y frontend, y las pruebas del backend. Semgrep ejecuta reglas `security-audit` y `owasp-top-ten`, deteniendo el pipeline ante hallazgos de severidad alta. El análisis se enfoca en OWASP Top 10: filtros para SQLi/NoSQLi, inyección de comandos y deserialización insegura, además del uso TLS/SSL del cliente Wazuh. Los reportes JSON de Bandit y Semgrep se publican como artefactos del workflow.

Lo que hay en esta carpeta está disponible para revisar, reparar y activar progresivamente:

- `jenkins/`: imagen de Jenkins con Docker CLI, `Jenkinsfile` con las etapas de tests de backend y frontend, SAST con SonarQube, Quality Gate, y DAST con OWASP ZAP contra la API y el frontend.
- `sonarqube/`: SonarQube autoalojado (no SonarCloud) con su propia base de datos Postgres.
- `zap/`: una configuración alternativa de OWASP ZAP en modo baseline.

## Antes de activar cualquier cosa

Ningún componente aquí fue verificado para esta entrega. Al menos el `docker-compose.yml` de `zap/` tiene una ruta de volumen absoluta que pertenece a otra máquina (`/home/fabian/...`) y no va a funcionar sin corregirla. Es esperable encontrar más de este tipo de problemas al intentar levantar Jenkins o SonarQube autoalojado.
