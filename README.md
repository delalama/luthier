# Luthier Wiki Saxo (MVP)

MVP de enciclopedia web para conocimiento de lutheria de saxofon con PostgreSQL.

## Incluye

- Alta de articulos
- Listado de articulos
- Busqueda por texto y categoria
- Vista detalle de articulo
- Edicion de articulo
- Seed inicial con un articulo base
- Endpoint de salud: `GET /health`
- Subida de fotos al articulo guardadas en PostgreSQL (`BYTEA`)
- Login de administrador para crear/editar
- CSRF + cabeceras `helmet` + rate limiting
- Validacion de firma real de imagen en uploads

## Stack

- Node.js + Express
- PostgreSQL
- CSS simple (sin framework)

## Requisitos

- Node.js 20+
- Docker (recomendado para PostgreSQL local)

## Arranque local (Windows PowerShell)

1. Instalar dependencias:

```powershell
npm.cmd install
```

2. Levantar PostgreSQL local:

```powershell
docker compose up -d
```

3. Crear `.env` desde ejemplo:

```powershell
Copy-Item .env.example .env
```

4. Ejecutar app:

```powershell
npm.cmd run dev
```

5. Abrir en navegador:

- http://localhost:3000

## Solucion al error "no existe la base de datos"

La app intenta crear automaticamente la base definida en `DATABASE_URL` antes de crear tablas.
Si tu usuario PostgreSQL no tiene permiso para crear bases de datos, crea la base manualmente:

```sql
CREATE DATABASE luthier_wiki;
```

## Variables de entorno

- `DATABASE_URL` (obligatoria)
- `PORT` (opcional, por defecto `3000`)
- `SESSION_SECRET` (obligatoria en produccion)
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD` o `ADMIN_PASSWORD_HASH` (`scrypt:<salt_hex>:<hash_hex>`)

Ejemplo:

```env
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/luthier_wiki
PORT=3000
SESSION_SECRET=change-this-secret
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin123
```

## Despliegue minimo (Render o Railway)

1. Sube este repo a GitHub.
2. Crea una base PostgreSQL gestionada en la plataforma.
3. Crea un servicio web con este repo.
4. Configura variables:
   - `DATABASE_URL`: la URL que te da la plataforma
   - `PORT`: normalmente no hace falta (la plataforma la inyecta)
5. Build command:

```bash
npm install
```

6. Start command:

```bash
npm start
```

## Despliegue con Docker

Este repo incluye `Dockerfile`.

Build local:

```bash
docker build -t luthier-wiki .
```

Run local:

```bash
docker run --rm -p 3000:3000 --env DATABASE_URL="postgresql://postgres:postgres@host.docker.internal:5432/luthier_wiki" luthier-wiki
```

## Modelo de datos (MVP)

Tabla `articles`:

- `slug` unico (URL amigable)
- `title`
- `summary`
- `content` (texto indexable para busqueda)
- `category`
- `tags` (array de texto)
- `image_urls` (urls externas detectadas del contenido)
- `author`
- `created_at`, `updated_at`

Tabla `article_images`:

- `article_id` (FK a `articles`)
- `file_name`
- `mime_type`
- `data` (`BYTEA`)
- `created_at`

## Siguientes pasos sugeridos

- Versionado de articulos (historial)
- Adjuntos con metadatos EXIF/autor
- Roles (lector/editor/admin)
- Busqueda full-text con `tsvector`


## Deployment
Deployed on https://docs.railway.com