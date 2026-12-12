---

# Guía de Despliegue en Producción

Este documento detalla los pasos necesarios para desplegar la aplicación en un entorno de producción, ya sea en un servidor con dominio público o en una red local utilizando certificados SSL autofirmados.

## Requisitos Previos

Antes de comenzar, asegúrate de tener instalado lo siguiente en tu servidor:

* **Docker**
* **Docker Compose**
* **Puertos 80 y 443** abiertos y disponibles en el firewall de tu servidor.
* Si vas a usar un dominio real, asegúrate de que el registro DNS (A o CNAME) apunte a la IP de tu servidor.

## Configuración Inicial

El proyecto utiliza un archivo `.env` en la raíz para gestionar las variables de entorno de los contenedores. Antes de ejecutar el proyecto, revisa y modifica las credenciales por defecto por motivos de seguridad:

```env
VITE_API_URL=/api
POSTGRES_DB=vulnerabilidades_db
POSTGRES_USER=admin
POSTGRES_PASSWORD=CHANGE_ME_STRONG_DB_PASSWORD
ENCRYPTION_KEY=CHANGE_ME_GENERATE_FERNET_KEY
JWT_SECRET=CHANGE_ME_GENERATE_RANDOM_32_BYTES_HEX

```

## Ejecución del Proyecto

El proyecto incluye un script interactivo llamado `iniciar_app.sh` que automatiza la configuración de red, la gestión de certificados SSL y el levantamiento de los contenedores Docker.

Para iniciar el despliegue, otorga permisos de ejecución al script y córrelo con permisos de administrador:

```bash
chmod +x iniciar_app.sh
sudo ./iniciar_app.sh

```

El script te presentará un menú con dos opciones:

### Opción 1: Sin Dominio (Certificados Autofirmados / Local)

Ideal para entornos de desarrollo cerrado o redes locales.

* **Qué hace:** Detiene contenedores previos, copia la configuración de `docker-compose.nodomain.yml` y genera certificados SSL autofirmados usando `openssl`.
* **Cronjobs:** Si existía una tarea de renovación automática de certificados Let's Encrypt de despliegues anteriores, el script la elimina de forma segura.
* **Servicios:** Levanta la base de datos (PostgreSQL 15), la API y el Frontend, exponiendo los puertos 80 y 443.

### Opción 2: Con Dominio (Certificados Let's Encrypt / Prod)

Esta es la opción recomendada para producción real expuesta a internet.

* **Qué necesitas:** El script te pedirá ingresar tu dominio (ej. `midominio.cl`) y un correo electrónico para los avisos de expiración de Let's Encrypt.
* **Qué hace:** 1.  Copia la configuración desde `docker-compose.domain.yml` y `nginx.domain.conf`.
2.  Solicita un certificado SSL oficial utilizando un contenedor temporal de Certbot en modo "standalone".
3.  Levanta la infraestructura (`db-api`, `api` y `frontend`). Certbot se ejecuta en contenedores temporales para emitir y renovar certificados.
* **Renovación Automática:** Si la obtención del certificado es exitosa, el script instala automáticamente un Cronjob en el sistema anfitrión (`# VULN_APP_CERTBOT_RENEWAL`) que ejecutará diariamente a las 03:00 AM el script `prod_config/renew_certificates.sh`. El frontend se detiene brevemente para liberar el puerto HTTP durante la validación standalone.

## Arquitectura de Servicios

En entorno de producción con dominio, Docker Compose levantará los siguientes servicios interconectados a través de la red `app-network`:

1. **db-api:** Base de datos PostgreSQL 15 con un volumen persistente `postgres_api_data`.
2. **api:** Backend construido desde la carpeta `./vuln-api`, con un *healthcheck* configurado que espera a que la base de datos esté lista antes de iniciar.
3. **frontend:** Servidor Nginx que expone los puertos 80 y 443, construido desde `./frontend`. Tiene montados los volúmenes para leer los certificados de Let's Encrypt.
4. **certbot** (Solo Opción 2): Imagen de ejecución temporal para gestionar certificados SSL.

## Endurecimiento de contenedores

Las imágenes de API, frontend y Jenkins usan builds multi-stage, tags de versión fijados y usuarios sin privilegios. Los servicios Compose se ejecutan sin root, con el sistema de archivos raíz en solo lectura y únicamente los volúmenes o `tmpfs` necesarios para persistencia y archivos temporales. Nginx escucha en los puertos internos 8080/8443, publicados como 80/443 en el host.

En Linux, Jenkins necesita que `DOCKER_GID` coincida con el grupo propietario de `/var/run/docker.sock` para que su usuario no-root pueda ejecutar los pasos Docker del pipeline; se puede obtener con `stat -c '%g' /var/run/docker.sock`. El acceso a ese socket otorga control sobre el daemon Docker del host, por lo que Jenkins debe limitarse a administradores de confianza.
