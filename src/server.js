
const path = require("node:path");
const crypto = require("node:crypto");
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const csrf = require("csurf");
const { Pool, Client } = require("pg");
const multer = require("multer");
const dotenv = require("dotenv");

dotenv.config();

const app = express();
const port = Number(process.env.PORT || 3000);

if (process.env.NODE_ENV === "production") {
  app.set("trust proxy", 1);
}

if (!process.env.DATABASE_URL) {
  throw new Error("Falta DATABASE_URL. Copia .env.example a .env y configura la conexion.");
}

const databaseUrl = String(process.env.DATABASE_URL).trim();
const pool = new Pool({ connectionString: databaseUrl });
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 8 },
});

const adminUsername = String(process.env.ADMIN_USERNAME || "admin").trim();
const adminPassword = String(process.env.ADMIN_PASSWORD || "admin123");
const adminPasswordHash = String(process.env.ADMIN_PASSWORD_HASH || "").trim();

if (!process.env.SESSION_SECRET) {
  console.warn("SESSION_SECRET no definido. Usa uno fuerte en produccion.");
}
if (!process.env.ADMIN_PASSWORD && !process.env.ADMIN_PASSWORD_HASH) {
  console.warn("Usando credenciales por defecto. Configura ADMIN_PASSWORD o ADMIN_PASSWORD_HASH.");
}

app.disable("x-powered-by");
app.use(express.urlencoded({ extended: true, limit: "1mb" }));

app.use(
  session({
    name: "luthier.sid",
    secret: String(process.env.SESSION_SECRET || "dev-only-secret-change-me"),
    proxy: process.env.NODE_ENV === "production",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 1000 * 60 * 60 * 8,
    },
  })
);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:", "https:"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
  })
);

app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
  })
);

const csrfProtection = csrf({
  ignoreMethods: ["GET", "HEAD", "OPTIONS"],
  value(req) {
    return (
      (req.body && req.body._csrf) ||
      (req.query && req.query._csrf) ||
      req.headers["csrf-token"] ||
      req.headers["x-csrf-token"] ||
      req.headers["x-xsrf-token"] ||
      ""
    );
  },
});

app.use(csrfProtection);
app.use(express.static(path.join(__dirname, "..", "public")));

function slugify(text) {
  return String(text || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\s-]/g, "")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-");
}

function splitTags(raw) {
  if (!raw) return [];
  return raw
    .split(",")
    .map((tag) => tag.trim().toLowerCase())
    .filter(Boolean)
    .slice(0, 20);
}

function splitImageUrls(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[\n,]/)
    .map((url) => url.trim())
    .filter((url) => /^https?:\/\//i.test(url))
    .slice(0, 20);
}

function esc(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function isAuthenticated(req) {
  return Boolean(req.session && req.session.user === adminUsername);
}

function safeNextPath(nextValue) {
  const next = String(nextValue || "").trim();
  if (!next.startsWith("/")) return "/";
  if (next.startsWith("//")) return "/";
  return next;
}

function withCsrfQuery(action, token) {
  const sep = action.includes("?") ? "&" : "?";
  return `${action}${sep}_csrf=${encodeURIComponent(token)}`;
}

function quoteIdentifier(value) {
  return `"${String(value).replace(/"/g, '""')}"`;
}

function parseDbName(connectionString) {
  const parsed = new URL(connectionString);
  return parsed.pathname.replace(/^\//, "").trim();
}

function getCsrfToken(req) {
  try {
    return req.csrfToken();
  } catch {
    return "";
  }
}

function authNav(req) {
  if (!req) return "";
  if (isAuthenticated(req)) {
    const token = getCsrfToken(req);
    return `
      <a href="/">Inicio</a>
      <a href="/articles/new">Nuevo articulo</a>
      <form class="inline-form" method="POST" action="/logout">
        <input type="hidden" name="_csrf" value="${esc(token)}" />
        <button type="submit">Salir</button>
      </form>
    `;
  }

  return `
    <a href="/">Inicio</a>
    <a href="/login">Entrar</a>
  `;
}

function pageLayout({ req, title, content }) {
  return `<!doctype html>
<html lang="es">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${esc(title)} | Luthier Wiki Saxo</title>
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <header class="header">
      <a class="brand" href="/">Luthier Wiki Saxo</a>
      <nav>
        ${authNav(req)}
      </nav>
    </header>
    <main class="container">
      ${content}
    </main>
  </body>
</html>`;
}

function verifyPassword(plainPassword) {
  const incoming = String(plainPassword || "");

  if (adminPasswordHash.startsWith("scrypt:")) {
    const parts = adminPasswordHash.split(":");
    if (parts.length === 3) {
      const saltHex = parts[1];
      const hashHex = parts[2];
      const expected = Buffer.from(hashHex, "hex");
      const actual = crypto.scryptSync(incoming, Buffer.from(saltHex, "hex"), expected.length);
      return crypto.timingSafeEqual(actual, expected);
    }
  }

  const expected = Buffer.from(adminPassword);
  const actual = Buffer.from(incoming);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function requireAuth(req, res, next) {
  if (isAuthenticated(req)) {
    next();
    return;
  }

  const redirectTo = encodeURIComponent(req.originalUrl || "/");
  res.redirect(`/login?next=${redirectTo}`);
}

function isRenderableImageUrl(value) {
  const url = String(value || "").trim();
  return /^https?:\/\//i.test(url) || /^\/images\/\d+$/i.test(url);
}

function normalizeImageSize(value) {
  const raw = String(value || "").trim().toLowerCase();
  if (!raw) return "";
  if (/^\d{1,4}$/.test(raw)) return `${raw}px`;
  if (/^\d{1,4}(\.\d+)?(px|%)$/.test(raw)) return raw;
  return "";
}

function parseTokenOptions(raw) {
  const opts = {};
  const parts = String(raw || "")
    .split("|")
    .map((part) => part.trim())
    .filter(Boolean);

  for (const part of parts) {
    const [k, ...rest] = part.split("=");
    if (!k || rest.length === 0) continue;
    opts[k.trim().toLowerCase()] = rest.join("=").trim();
  }

  return opts;
}

function parseImageTokenLine(line) {
  const match = String(line || "").trim().match(/^\[(img|img-upload):([^\]|]+)(?:\|(.+))?\]$/i);
  if (!match) return null;

  const kind = match[1].toLowerCase();
  const source = match[2].trim();
  const options = parseTokenOptions(match[3] || "");

  return {
    kind,
    source,
    width: normalizeImageSize(options.w || options.width),
    height: normalizeImageSize(options.h || options.height),
  };
}

function parseSelectedImageIds(raw) {
  const values = Array.isArray(raw) ? raw : [raw];
  const ids = values
    .map((value) => Number(value))
    .filter((value) => Number.isInteger(value) && value > 0);
  return [...new Set(ids)];
}

function removeDeletedImageTokens(content, deletedImageIds) {
  if (!Array.isArray(deletedImageIds) || deletedImageIds.length === 0) {
    return String(content || "");
  }

  const deletedSet = new Set(deletedImageIds.map((id) => Number(id)));
  const lines = String(content || "").split("\n");
  const keptLines = lines.filter((line) => {
    const token = parseImageTokenLine(line);
    if (!token || token.kind !== "img") return true;

    const match = token.source.match(/^\/images\/(\d+)$/i);
    if (!match) return true;

    const imageId = Number(match[1]);
    return !deletedSet.has(imageId);
  });

  return keptLines.join("\n").trim();
}

function renderContentWithImageTokens(rawContent) {
  const usedImageUrls = new Set();
  const lines = String(rawContent || "").split("\n");
  const htmlLines = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const token = parseImageTokenLine(trimmed);
    if (token && token.kind === "img") {
      const imageUrl = token.source;
      if (isRenderableImageUrl(imageUrl)) {
        usedImageUrls.add(imageUrl);
        const styleParts = [];
        if (token.width) styleParts.push(`width:${token.width}`);
        if (token.height) styleParts.push(`height:${token.height}`);
        const styleAttr = styleParts.length ? ` style="${esc(styleParts.join(";"))}"` : "";

        htmlLines.push(
          `<figure class="photo in-content"><img src="${esc(imageUrl)}" alt="Imagen del articulo" loading="lazy"${styleAttr} /></figure>`
        );
        continue;
      }
    }

    htmlLines.push(`<p>${esc(line)}</p>`);
  }

  return {
    html: htmlLines.join(""),
    usedImageUrls,
  };
}

function detectImageMime(buffer) {
  if (!buffer || buffer.length < 12) return null;

  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return "image/png";
  }

  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }

  if (buffer[0] === 0x47 && buffer[1] === 0x49 && buffer[2] === 0x46 && buffer[3] === 0x38) {
    return "image/gif";
  }

  const riff = buffer.slice(0, 4).toString("ascii") === "RIFF";
  const webp = buffer.slice(8, 12).toString("ascii") === "WEBP";
  if (riff && webp) {
    return "image/webp";
  }

  return null;
}
async function ensureDatabaseExists(connectionString) {
  const dbName = parseDbName(connectionString);
  if (!dbName) return;

  const adminUrl = new URL(connectionString);
  adminUrl.pathname = "/postgres";
  adminUrl.search = "";

  const client = new Client({ connectionString: adminUrl.toString() });
  await client.connect();

  try {
    const exists = await client.query("SELECT 1 FROM pg_database WHERE datname = $1", [dbName]);
    if (exists.rowCount === 0) {
      await client.query(`CREATE DATABASE ${quoteIdentifier(dbName)}`);
      console.log(`Base de datos creada automaticamente: ${dbName}`);
    }
  } finally {
    await client.end();
  }
}

async function initDb() {
  const seedImages = [
    "https://images.unsplash.com/photo-1511379938547-c1f69419868d?auto=format&fit=crop&w=1400&q=80",
    "https://images.unsplash.com/photo-1520166012956-add9ba0835cb?auto=format&fit=crop&w=1400&q=80",
    "https://images.unsplash.com/photo-1514320291840-2e0a9bf2a9ae?auto=format&fit=crop&w=1400&q=80",
  ];

  await pool.query(`
    CREATE TABLE IF NOT EXISTS articles (
      id BIGSERIAL PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      content TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'general',
      tags TEXT[] NOT NULL DEFAULT '{}',
      image_urls TEXT[] NOT NULL DEFAULT '{}',
      author TEXT NOT NULL DEFAULT 'equipo',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE articles ADD COLUMN IF NOT EXISTS image_urls TEXT[] NOT NULL DEFAULT '{}';

    CREATE INDEX IF NOT EXISTS idx_articles_title ON articles (title);
    CREATE INDEX IF NOT EXISTS idx_articles_category ON articles (category);
    CREATE INDEX IF NOT EXISTS idx_articles_updated_at ON articles (updated_at DESC);

    CREATE TABLE IF NOT EXISTS article_images (
      id BIGSERIAL PRIMARY KEY,
      article_id BIGINT NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
      file_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      data BYTEA NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_article_images_article_id ON article_images (article_id);
  `);

  const seedSlug = "ajuste-de-zapatillas";
  const existing = await pool.query("SELECT 1 FROM articles WHERE slug = $1", [seedSlug]);

  if (existing.rowCount === 0) {
    await pool.query(
      `
      INSERT INTO articles (slug, title, summary, content, category, tags, image_urls, author)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      `,
      [
        seedSlug,
        "Ajuste de zapatillas en saxofon",
        "Guia base para diagnosticar fugas y ajustar cierre de zapatillas.",
        "1. Verifica asiento de cada zapatilla con luz de fuga.\n2. Ajusta tension de muelles antes de doblar llaves.\n3. Corrige nivelado y resonadores al final.\n4. Repite test de estanqueidad por secciones.",
        "mecanica",
        ["zapatillas", "fugas", "ajuste"],
        seedImages,
        "mvp-seed",
      ]
    );
  }

  await pool.query(
    `
    UPDATE articles
    SET image_urls = $2,
        updated_at = NOW()
    WHERE slug = $1
      AND (image_urls IS NULL OR cardinality(image_urls) = 0)
    `,
    [seedSlug, seedImages]
  );
}

async function insertUploadedImages(articleId, files) {
  if (!Array.isArray(files) || files.length === 0) return [];
  const urls = [];

  for (const file of files) {
    if (!file || !file.buffer) continue;

    const safeMime = detectImageMime(file.buffer);
    if (!safeMime) {
      continue;
    }

    const result = await pool.query(
      `
      INSERT INTO article_images (article_id, file_name, mime_type, data)
      VALUES ($1, $2, $3, $4)
      RETURNING id
      `,
      [articleId, file.originalname || "imagen", safeMime, file.buffer]
    );
    urls.push(`/images/${result.rows[0].id}`);
  }

  return urls;
}

function replacePendingUploadTokens(content, uploadedUrls) {
  if (!Array.isArray(uploadedUrls) || uploadedUrls.length === 0) return String(content || "");

  return String(content || "").replace(/\[img-upload:(\d+)([^\]]*)\]/gi, (_full, idxRaw, restRaw) => {
    const index = Number(idxRaw);
    if (!Number.isInteger(index) || index < 1 || index > uploadedUrls.length) return "";
    const url = uploadedUrls[index - 1];
    const rest = String(restRaw || "");
    return `[img:${url}${rest}]`;
  });
}

async function uniqueSlug(baseSlug, ignoreId = null) {
  const cleanBase = baseSlug || `articulo-${Date.now()}`;
  let attempt = cleanBase;
  let i = 1;

  while (true) {
    const query = ignoreId
      ? "SELECT id FROM articles WHERE slug = $1 AND id <> $2"
      : "SELECT id FROM articles WHERE slug = $1";
    const params = ignoreId ? [attempt, ignoreId] : [attempt];
    const result = await pool.query(query, params);

    if (result.rowCount === 0) return attempt;
    attempt = `${cleanBase}-${i}`;
    i += 1;
  }
}

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true });
});

app.get("/login", (req, res) => {
  if (isAuthenticated(req)) {
    res.redirect("/");
    return;
  }

  const next = safeNextPath(req.query.next);
  const token = getCsrfToken(req);
  const content = `
    <section class="card auth-card">
      <h1>Entrar</h1>
      <form method="POST" action="/login" class="editor">
        <input type="hidden" name="_csrf" value="${esc(token)}" />
        <input type="hidden" name="next" value="${esc(next)}" />
        <label>Usuario <input required name="username" autocomplete="username" /></label>
        <label>Contrasena <input required type="password" name="password" autocomplete="current-password" /></label>
        <button type="submit">Entrar</button>
      </form>
    </section>
  `;

  res.send(pageLayout({ req, title: "Entrar", content }));
});

app.post(
  "/login",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
  }),
  (req, res) => {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");
    const next = safeNextPath(req.body.next || "/");

    if (username !== adminUsername || !verifyPassword(password)) {
      const token = getCsrfToken(req);
      const content = `
        <section class="card auth-card">
          <h1>Entrar</h1>
          <p class="error">Credenciales invalidas.</p>
          <form method="POST" action="/login" class="editor">
            <input type="hidden" name="_csrf" value="${esc(token)}" />
            <input type="hidden" name="next" value="${esc(next)}" />
            <label>Usuario <input required name="username" autocomplete="username" /></label>
            <label>Contrasena <input required type="password" name="password" autocomplete="current-password" /></label>
            <button type="submit">Entrar</button>
          </form>
        </section>
      `;

      res.status(401).send(pageLayout({ req, title: "Entrar", content }));
      return;
    }

    req.session.regenerate((err) => {
      if (err) {
        res.status(500).send("No se pudo iniciar sesion");
        return;
      }

      req.session.user = adminUsername;
      res.redirect(next);
    });
  }
);

app.post("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("luthier.sid");
    res.redirect("/");
  });
});

app.get("/images/:id", async (req, res, next) => {
  try {
    const imageId = Number(req.params.id);
    if (!Number.isInteger(imageId) || imageId <= 0) {
      res.status(400).send("ID de imagen invalido.");
      return;
    }

    const { rows } = await pool.query("SELECT mime_type, data FROM article_images WHERE id = $1", [imageId]);
    const image = rows[0];

    if (!image) {
      res.status(404).send("Imagen no encontrada.");
      return;
    }

    res.setHeader("Content-Type", image.mime_type);
    res.setHeader("Cache-Control", "public, max-age=604800");
    res.send(image.data);
  } catch (error) {
    next(error);
  }
});
app.get("/", async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    const category = String(req.query.category || "").trim();

    const { rows } = await pool.query(
      `
      SELECT slug, title, summary, category, tags, updated_at
      FROM articles
      WHERE ($1 = '' OR title ILIKE '%' || $1 || '%' OR content ILIKE '%' || $1 || '%')
        AND ($2 = '' OR category ILIKE $2)
      ORDER BY updated_at DESC
      LIMIT 100
      `,
      [q, category]
    );

    const list = rows
      .map(
        (article) => `
        <article class="card">
          <h3><a href="/articles/${esc(article.slug)}">${esc(article.title)}</a></h3>
          <p>${esc(article.summary || "Sin resumen")}</p>
          <p class="meta">Categoria: ${esc(article.category)} | Etiquetas: ${esc((article.tags || []).join(", ") || "-")} | Actualizado: ${new Date(article.updated_at).toLocaleDateString("es-ES")}</p>
        </article>
      `
      )
      .join("");

    const content = `
      <section class="hero">
        <h1>Enciclopedia de Luthieria de Saxo</h1>
        <p>Version simple para crear posts rapidos con texto y fotos.</p>
      </section>

      <form class="filters" method="GET" action="/">
        <input type="text" name="q" placeholder="Buscar por titulo o contenido" value="${esc(q)}" />
        <input type="text" name="category" placeholder="Categoria (ej: mecanica)" value="${esc(category)}" />
        <button type="submit">Buscar</button>
      </form>

      <section class="grid">
        ${list || '<p class="empty">No hay articulos para este filtro.</p>'}
      </section>
    `;

    res.send(pageLayout({ req, title: "Inicio", content }));
  } catch (error) {
    next(error);
  }
});

app.get("/articles/new", requireAuth, (req, res) => {
  const csrfToken = getCsrfToken(req);
  const content = `
    <h1>Nuevo articulo</h1>
    <form class="editor" method="POST" action="${withCsrfQuery("/articles", csrfToken)}" enctype="multipart/form-data">
      <label>Titulo <input required name="title" maxlength="180" /></label>
      <label>Slug (opcional) <input name="slug" maxlength="200" /></label>
      <label>Resumen <textarea name="summary" rows="2" maxlength="280"></textarea></label>
      <label>Categoria <input name="category" value="general" maxlength="60" /></label>
      <label>Etiquetas (coma separadas) <input name="tags" placeholder="zapatillas, resonadores" /></label>
      <label>Fotos por URL (opcional)
        <textarea id="imageUrlsText" name="imageUrls" rows="3" placeholder="https://... (una por linea o coma)"></textarea>
      </label>
      <label>Subir fotos (se guardan en la base de datos)
        <input id="photosInput" type="file" name="photos" accept="image/*" multiple />
      </label>
      <label>Autor <input name="author" value="equipo" maxlength="80" /></label>
      <label>Contenido
        <textarea required id="contentText" name="content" rows="14" placeholder="Escribe tu post aqui. Para insertar foto en posicion usa una linea: [img:https://... o /images/123]"></textarea>
      </label>
      <label>Tamano por defecto para insertar
        <div class="size-row">
          <input id="imgWidth" type="text" placeholder="ancho (ej: 100% o 420px)" value="100%" />
          <input id="imgHeight" type="text" placeholder="alto opcional (ej: 240px)" />
        </div>
      </label>
      <section>
        <p class="meta">Previsualizacion URLs y boton Insertar en cursor:</p>
        <div id="urlPreview" class="token-preview"></div>
      </section>
      <section>
        <p class="meta">Previsualizacion subidas y boton Insertar en cursor:</p>
        <div id="uploadPreview" class="token-preview"></div>
      </section>
      <p class="meta">El marcador se inserta como <code>[img:URL|w=100%|h=240px]</code>. Para fotos nuevas usa <code>[img-upload:1|w=100%]</code>.</p>
      <button type="submit">Guardar articulo</button>
    </form>
    <script src="/post-editor.js"></script>
  `;

  res.send(pageLayout({ req, title: "Nuevo articulo", content }));
});

app.post("/articles", requireAuth, upload.array("photos", 8), async (req, res, next) => {
  try {
    const title = String(req.body.title || "").trim();
    const providedSlug = slugify(req.body.slug);
    const summary = String(req.body.summary || "").trim();
    let content = String(req.body.content || "").trim();
    const category = String(req.body.category || "general").trim().toLowerCase();
    const author = String(req.body.author || "equipo").trim();
    const tags = splitTags(req.body.tags);
    const imageUrls = splitImageUrls(req.body.imageUrls);

    if (!title || !content) {
      res.status(400).send(pageLayout({ req, title: "Error", content: "<p>titulo y contenido son obligatorios.</p>" }));
      return;
    }

    const baseSlug = providedSlug || slugify(title);
    const slug = await uniqueSlug(baseSlug);

    const inserted = await pool.query(
      `
      INSERT INTO articles (slug, title, summary, content, category, tags, image_urls, author)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      RETURNING id
      `,
      [slug, title, summary, content, category || "general", tags, imageUrls, author || "equipo"]
    );

    const uploadedUrls = await insertUploadedImages(inserted.rows[0].id, req.files);
    if (uploadedUrls.length > 0) {
      content = replacePendingUploadTokens(content, uploadedUrls);
      await pool.query(
        `
        UPDATE articles
        SET content = $1,
            updated_at = NOW()
        WHERE id = $2
        `,
        [content, inserted.rows[0].id]
      );
    }

    res.redirect(`/articles/${slug}`);
  } catch (error) {
    next(error);
  }
});

app.get("/articles/:slug", async (req, res, next) => {
  try {
    const { rows } = await pool.query("SELECT * FROM articles WHERE slug = $1", [req.params.slug]);
    const article = rows[0];

    if (!article) {
      res.status(404).send(pageLayout({ req, title: "No encontrado", content: "<p>Articulo no encontrado.</p>" }));
      return;
    }

    const uploadedImagesResult = await pool.query(
      "SELECT id FROM article_images WHERE article_id = $1 ORDER BY created_at ASC",
      [article.id]
    );
    const uploadedUrls = uploadedImagesResult.rows.map((image) => `/images/${image.id}`);
    const externalUrls = (article.image_urls || []).filter((url) => /^https?:\/\//i.test(url));

    const rendered = renderContentWithImageTokens(article.content);
    const unusedUploadedUrls = uploadedUrls.filter((url) => !rendered.usedImageUrls.has(url));
    const unusedExternalUrls = externalUrls.filter((url) => !rendered.usedImageUrls.has(url));

    const uploadedGallery = unusedUploadedUrls
      .map(
        (url, index) => `
          <figure class="photo">
            <img src="${esc(url)}" alt="${esc(article.title)} - imagen subida ${index + 1}" loading="lazy" />
          </figure>
        `
      )
      .join("");

    const gallery = unusedExternalUrls
      .map(
        (url, index) => `
          <figure class="photo">
            <img src="${esc(url)}" alt="${esc(article.title)} - foto ${index + 1}" loading="lazy" />
          </figure>
        `
      )
      .join("");

    const csrfToken = getCsrfToken(req);
    const content = `
      <article class="article">
        <h1>${esc(article.title)}</h1>
        <p class="meta">Categoria: ${esc(article.category)} | Etiquetas: ${esc((article.tags || []).join(", ") || "-")} | Autor: ${esc(article.author)}</p>
        <p>${esc(article.summary || "")}</p>
        <section class="article-body">
          ${rendered.html || `<pre>${esc(article.content)}</pre>`}
        </section>
        ${uploadedGallery ? `<h3>Fotos subidas</h3><section class="photos">${uploadedGallery}</section>` : ""}
        ${gallery ? `<h3>Fotos por URL</h3><section class="photos">${gallery}</section>` : ""}
        <div class="actions">
          ${isAuthenticated(req) ? `<a class="button" href="/articles/${esc(article.slug)}/edit">Editar</a>` : ""}
          ${
            isAuthenticated(req)
              ? `<form class="inline-form" method="POST" action="${withCsrfQuery(
                  `/articles/${esc(article.slug)}/delete`,
                  csrfToken
                )}" onsubmit="return confirm('¿Seguro que quieres eliminar este articulo?');"><input type="hidden" name="_csrf" value="${esc(
                  csrfToken
                )}" /><button class="danger" type="submit">Eliminar</button></form>`
              : ""
          }
          <a class="button ghost" href="/">Volver</a>
        </div>
      </article>
    `;

    res.send(pageLayout({ req, title: article.title, content }));
  } catch (error) {
    next(error);
  }
});
app.get("/articles/:slug/edit", requireAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query("SELECT * FROM articles WHERE slug = $1", [req.params.slug]);
    const article = rows[0];

    if (!article) {
      res.status(404).send(pageLayout({ req, title: "No encontrado", content: "<p>Articulo no encontrado.</p>" }));
      return;
    }

    const uploadedImagesResult = await pool.query(
      "SELECT id, file_name FROM article_images WHERE article_id = $1 ORDER BY created_at ASC",
      [article.id]
    );

    const uploadedList = uploadedImagesResult.rows
      .map(
        (image) =>
          `<li><a href="/images/${image.id}" target="_blank" rel="noreferrer">${esc(image.file_name)}</a> <button class="insert-token" type="button" data-token-base="/images/${image.id}">Insertar en cursor</button> <label class="delete-check"><input type="checkbox" name="deleteImageIds" value="${image.id}" /> Borrar al guardar</label></li>`
      )
      .join("");
    const externalList = (article.image_urls || [])
      .map(
        (url) =>
          `<li><a href="${esc(url)}" target="_blank" rel="noreferrer">${esc(url)}</a> <button class="insert-token" type="button" data-token-base="${esc(url)}">Insertar en cursor</button></li>`
      )
      .join("");

    const csrfToken = getCsrfToken(req);
    const content = `
      <h1>Editar articulo</h1>
      <form class="editor" method="POST" action="${withCsrfQuery(`/articles/${esc(article.slug)}/edit`, csrfToken)}" enctype="multipart/form-data">
        <label>Titulo <input required name="title" maxlength="180" value="${esc(article.title)}" /></label>
        <label>Slug <input required name="slug" maxlength="200" value="${esc(article.slug)}" /></label>
        <label>Resumen <textarea name="summary" rows="2" maxlength="280">${esc(article.summary || "")}</textarea></label>
        <label>Categoria <input name="category" value="${esc(article.category || "general")}" maxlength="60" /></label>
        <label>Etiquetas (coma separadas) <input name="tags" value="${esc((article.tags || []).join(", "))}" /></label>
        <label>Fotos por URL (opcional)
          <textarea id="imageUrlsText" name="imageUrls" rows="3">${esc((article.image_urls || []).join("\n"))}</textarea>
        </label>
        <label>Subir nuevas fotos (se agregan al articulo y se guardan en DB)
          <input id="photosInput" type="file" name="photos" accept="image/*" multiple />
        </label>
        ${uploadedList ? `<p class="meta">Fotos ya subidas (DB):</p><ul class="inline-list">${uploadedList}</ul>` : ""}
        ${externalList ? `<p class="meta">Fotos por URL:</p><ul class="inline-list">${externalList}</ul>` : ""}
        <label>Autor <input name="author" value="${esc(article.author || "equipo")}" maxlength="80" /></label>
        <label>Contenido
          <textarea required id="contentText" name="content" rows="14">${esc(article.content)}</textarea>
        </label>
        <label>Tamano por defecto para insertar
          <div class="size-row">
            <input id="imgWidth" type="text" placeholder="ancho (ej: 100% o 420px)" value="100%" />
            <input id="imgHeight" type="text" placeholder="alto opcional (ej: 240px)" />
          </div>
        </label>
      
        
        <button type="submit">Guardar cambios</button>
      </form>
      <script src="/post-editor.js"></script>
    `;

    res.send(pageLayout({ req, title: `Editar ${article.title}`, content }));
  } catch (error) {
    next(error);
  }
});

app.post("/articles/:slug/edit", requireAuth, upload.array("photos", 8), async (req, res, next) => {
  try {
    const { rows } = await pool.query("SELECT id FROM articles WHERE slug = $1", [req.params.slug]);
    const current = rows[0];

    if (!current) {
      res.status(404).send(pageLayout({ req, title: "No encontrado", content: "<p>Articulo no encontrado.</p>" }));
      return;
    }

    const title = String(req.body.title || "").trim();
    const incomingSlug = slugify(req.body.slug || req.params.slug);
    const summary = String(req.body.summary || "").trim();
    let content = String(req.body.content || "").trim();
    const category = String(req.body.category || "general").trim().toLowerCase();
    const author = String(req.body.author || "equipo").trim();
    const tags = splitTags(req.body.tags);
    const imageUrls = splitImageUrls(req.body.imageUrls);
    const selectedToDelete = parseSelectedImageIds(req.body.deleteImageIds);

    if (!title || !incomingSlug || !content) {
      res.status(400).send(pageLayout({ req, title: "Error", content: "<p>titulo, slug y contenido son obligatorios.</p>" }));
      return;
    }

    const slug = await uniqueSlug(incomingSlug, current.id);

    let deletedImageIds = [];
    if (selectedToDelete.length > 0) {
      const deletedResult = await pool.query(
        `
        DELETE FROM article_images
        WHERE article_id = $1
          AND id = ANY($2::bigint[])
        RETURNING id
        `,
        [current.id, selectedToDelete]
      );
      deletedImageIds = deletedResult.rows.map((row) => Number(row.id));
    }

    const uploadedUrls = await insertUploadedImages(current.id, req.files);
    content = removeDeletedImageTokens(content, deletedImageIds);
    if (uploadedUrls.length > 0) {
      content = replacePendingUploadTokens(content, uploadedUrls);
    }

    await pool.query(
      `
      UPDATE articles
      SET slug = $1,
          title = $2,
          summary = $3,
          content = $4,
          category = $5,
          tags = $6,
          image_urls = $7,
          author = $8,
          updated_at = NOW()
      WHERE id = $9
      `,
      [slug, title, summary, content, category || "general", tags, imageUrls, author || "equipo", current.id]
    );

    res.redirect(`/articles/${slug}`);
  } catch (error) {
    next(error);
  }
});

app.post("/articles/:slug/delete", requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query("DELETE FROM articles WHERE slug = $1 RETURNING id", [req.params.slug]);

    if (result.rowCount === 0) {
      res.status(404).send(pageLayout({ req, title: "No encontrado", content: "<p>Articulo no encontrado.</p>" }));
      return;
    }

    res.redirect("/");
  } catch (error) {
    next(error);
  }
});

app.use((err, req, res, next) => {
  if (err && err.code === "EBADCSRFTOKEN") {
    res.status(403).send(pageLayout({ req, title: "CSRF", content: "<p>Sesion invalida o formulario expirado. Recarga la pagina e intenta de nuevo.</p>" }));
    return;
  }
  next(err);
});

app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).send(
    pageLayout({
      req,
      title: "Error interno",
      content: `<p>Se produjo un error en el servidor.</p><pre>${esc(err.message)}</pre>`,
    })
  );
});

async function start() {
  await ensureDatabaseExists(databaseUrl);
  await initDb();
  app.listen(port, () => {
    console.log(`Luthier Wiki MVP corriendo en http://localhost:${port}`);
  });
}

start().catch((error) => {
  console.error("No se pudo iniciar la app:", error);
  process.exit(1);
});
