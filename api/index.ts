/**
 * api/index.ts — complete backend in a single file.
 *
 * Vercel routes every /api/* request here via vercel.json rewrites.
 * Data is read from server/data/*.json (bundled via includeFiles).
 * Writes are held in-memory per Lambda instance; on Vercel they reset
 * between cold starts. Locally, writes persist to disk as normal.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";

import express, { type Request, type Response, type NextFunction } from "express";
import cors from "cors";
import multer from "multer";

// ─── Paths ────────────────────────────────────────────────────────────────────

const DATA_DIR = (() => {
  try {
    const apiDir = path.dirname(fileURLToPath(import.meta.url));
    const p = path.resolve(apiDir, "../server/data");
    if (fs.existsSync(p)) return p;
  } catch {}
  return path.join(process.cwd(), "server/data");
})();

const UPLOADS_DIR = process.env.VERCEL ? "/tmp/uploads" : path.join(process.cwd(), "uploads");

console.log("[api] DATA_DIR:", DATA_DIR);

// ─── In-memory data store ─────────────────────────────────────────────────────
// Seeded from JSON on first access. Writes are always applied in-memory;
// disk writes succeed locally and are silently ignored on Vercel's read-only fs.

const store = new Map<string, unknown>();

function readData<T>(file: string): T {
  if (!store.has(file)) {
    try {
      store.set(file, JSON.parse(fs.readFileSync(path.join(DATA_DIR, file), "utf-8")));
    } catch {
      store.set(file, file === "settings.json" ? {} : []);
    }
  }
  return store.get(file) as T;
}

function writeData<T>(file: string, data: T): void {
  store.set(file, data);
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(path.join(DATA_DIR, file), JSON.stringify(data, null, 2), "utf-8");
  } catch { /* read-only on Vercel — in-memory write above is sufficient */ }
}

// ─── Stateless HMAC token ─────────────────────────────────────────────────────

const ADMIN_USERNAME = "admin";
const ADMIN_PASSWORD = "fashionbazar01";

const SECRET = "fb-token-secret-2025";
const TOKEN_TTL = 7 * 24 * 60 * 60 * 1000; // 7 days

function createToken(): string {
  const expiry = String(Date.now() + TOKEN_TTL);
  const sig = crypto.createHmac("sha256", SECRET).update(expiry).digest("hex");
  return `${expiry}.${sig}`;
}

function isValidToken(token: string): boolean {
  try {
    const dot = token.indexOf(".");
    if (dot === -1) return false;
    const expiry = token.slice(0, dot);
    const sig = token.slice(dot + 1);
    if (Date.now() > parseInt(expiry, 10)) return false;
    const expected = crypto.createHmac("sha256", SECRET).update(expiry).digest("hex");
    if (sig.length !== expected.length) return false;
    return crypto.timingSafeEqual(Buffer.from(sig, "hex"), Buffer.from(expected, "hex"));
  } catch { return false; }
}

// ─── Express ──────────────────────────────────────────────────────────────────

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));
app.use("/uploads", express.static(UPLOADS_DIR));

const upload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter(_req, file, cb) {
    const ok = ["image/jpeg", "image/png", "image/webp", "image/gif", "image/avif"].includes(file.mimetype);
    cb(ok ? null : new Error("Only image files are allowed"), ok);
  },
});

function auth(req: Request, res: Response, next: NextFunction): void {
  const token = req.headers.authorization?.slice(7);
  if (!token || !isValidToken(token)) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  next();
}

// ─── Types ────────────────────────────────────────────────────────────────────

interface Settings {
  storeName?: string; whatsappNumber?: string; supportEmail?: string; address?: string;
  facebook?: string; instagram?: string; tiktok?: string; youtube?: string;
  metaTitle?: string; metaDescription?: string; keywords?: string;
  logo?: string; favicon?: string;
  announcementEnabled?: boolean; announcementText?: string;
  announcementBgColor?: string; announcementTextColor?: string;
  announcementCtaText?: string; announcementCtaLink?: string;
}

interface Product {
  id: string; name: string; slug: string; category: string;
  price: number; oldPrice?: number | null;
  description: string; features: string[];
  rating: number; reviewCount: number;
  image: string; thumbImage?: string; mediumImage?: string; gallery: string[];
  status: "active" | "draft"; availability: "available" | "limited" | "soldOut";
  badge?: string;
  isFeatured: boolean; isTrending: boolean; isBestSeller: boolean; isNew: boolean;
  createdAt: string; updatedAt: string;
}

interface Category {
  id: string; name: string; slug: string; description?: string; image?: string;
  status: "active" | "draft"; order: number; createdAt: string;
}

interface Review {
  id: string; productId?: string | null;
  customerName: string; customerCity: string;
  rating: number; text: string; customerImage?: string | null;
  isApproved: boolean; isFeatured: boolean; createdAt: string;
}

interface HomepageConfig {
  heroTitle: string; heroSubtitle: string; heroCtaText: string; heroCtaLink: string;
  heroBanners: string[];
  featuredProductIds: string[]; trendingProductIds: string[];
  bestSellerProductIds: string[]; newArrivalProductIds: string[];
  showHero: boolean; showCategories: boolean; showFeatured: boolean;
  showTrending: boolean; showBestSellers: boolean; showNewArrivals: boolean;
  showReviews: boolean; showStats: boolean; showNewsletter: boolean; showPromoBanner: boolean;
}


// ═══════════════════════════════════════════════════════════════════════════════
// Routes
// ═══════════════════════════════════════════════════════════════════════════════

// ─── Health ───────────────────────────────────────────────────────────────────

app.get("/api/health", (_req, res) => res.json({ ok: true }));

// ─── Auth ─────────────────────────────────────────────────────────────────────

app.get("/api/auth/needs-setup", (_req, res) => res.json({ needsSetup: false }));

app.post("/api/auth/login", (req, res) => {
  try {
    const { username, password } = req.body as { username?: string; password?: string };
    if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    res.json({ success: true, token: createToken(), username });
  } catch { res.status(500).json({ error: "Login failed" }); }
});

app.get("/api/auth/me", (req, res) => {
  const token = req.headers.authorization?.slice(7);
  if (token && isValidToken(token)) res.json({ authenticated: true });
  else res.status(401).json({ authenticated: false });
});

app.post("/api/auth/logout", (_req, res) => res.json({ ok: true }));

// ─── Products ─────────────────────────────────────────────────────────────────
// Specific sub-paths (/index, /all) must be registered before the /:id wildcard.

app.get("/api/products/index", (_req, res) => {
  try {
    const idx = readData<Product[]>("products.json")
      .filter(p => p.status === "active")
      .map(({ id, name, slug, price, oldPrice, image, thumbImage, mediumImage,
               category, rating, reviewCount, isFeatured, isTrending,
               isBestSeller, isNew, status, availability, badge }) => ({
        id, name, slug, price, oldPrice, image, thumbImage, mediumImage,
        category, rating, reviewCount, isFeatured, isTrending,
        isBestSeller, isNew, status, availability: availability ?? "available", badge,
      }));
    res.json(idx);
  } catch { res.status(500).json({ error: "Failed to load product index" }); }
});

app.get("/api/products/all", auth, (_req, res) => {
  try { res.json(readData<Product[]>("products.json")); }
  catch { res.status(500).json({ error: "Failed to load products" }); }
});

app.get("/api/products/:id", (req, res) => {
  try {
    const p = readData<Product[]>("products.json").find(x => x.id === req.params.id || x.slug === req.params.id);
    if (!p) { res.status(404).json({ error: "Product not found" }); return; }
    res.json(p);
  } catch { res.status(500).json({ error: "Failed to load product" }); }
});

app.get("/api/products", (req, res) => {
  try {
    const q = req.query as Record<string, string>;
    let list = readData<Product[]>("products.json");
    if (q.status)               list = list.filter(p => p.status === q.status);
    else                        list = list.filter(p => p.status === "active");
    if (q.category)             list = list.filter(p => p.category === q.category);
    if (q.featured === "true")  list = list.filter(p => p.isFeatured);
    if (q.trending === "true")  list = list.filter(p => p.isTrending);
    if (q.bestSeller === "true") list = list.filter(p => p.isBestSeller);
    if (q.isNew === "true")     list = list.filter(p => p.isNew);
    if (q.availability)         list = list.filter(p => p.availability === q.availability);
    if (q.q) {
      const lq = q.q.toLowerCase();
      list = list.filter(p => p.name.toLowerCase().includes(lq) || p.description.toLowerCase().includes(lq));
    }
    if (q.page !== undefined) {
      const page  = Math.max(1, parseInt(q.page, 10) || 1);
      const limit = Math.min(100, Math.max(1, parseInt(q.limit ?? "12", 10)));
      const total = list.length;
      const pages = Math.ceil(total / limit);
      res.json({ data: list.slice((page - 1) * limit, page * limit), total, page, pages, limit });
      return;
    }
    if (q.limit) list = list.slice(0, parseInt(q.limit, 10));
    res.json(list);
  } catch { res.status(500).json({ error: "Failed to load products" }); }
});

app.post("/api/products", auth, (req, res) => {
  try {
    const list = readData<Product[]>("products.json");
    const b = req.body as Partial<Product>;
    const now = new Date().toISOString();
    const item: Product = {
      id:           `prod-${crypto.randomBytes(4).toString("hex")}`,
      name:         b.name ?? "",
      slug:         b.slug ?? (b.name ?? "").toLowerCase().replace(/\s+/g, "-").replace(/[^a-z0-9-]/g, ""),
      category:     b.category ?? "men",
      price:        Number(b.price) || 0,
      oldPrice:     b.oldPrice ? Number(b.oldPrice) : null,
      description:  b.description ?? "",
      features:     Array.isArray(b.features) ? b.features : [],
      rating:       Number(b.rating) || 5,
      reviewCount:  Number(b.reviewCount) || 0,
      image:        b.image ?? "", thumbImage: b.thumbImage, mediumImage: b.mediumImage,
      gallery:      Array.isArray(b.gallery) ? b.gallery : [],
      status:       b.status ?? "active",
      availability: b.availability ?? "available",
      badge:        b.badge ?? "",
      isFeatured:   Boolean(b.isFeatured), isTrending:   Boolean(b.isTrending),
      isBestSeller: Boolean(b.isBestSeller), isNew:      Boolean(b.isNew),
      createdAt: now, updatedAt: now,
    };
    list.push(item);
    writeData("products.json", list);
    res.status(201).json(item);
  } catch { res.status(500).json({ error: "Failed to create product" }); }
});

app.put("/api/products/:id", auth, (req, res) => {
  try {
    const list = readData<Product[]>("products.json");
    const idx  = list.findIndex(p => p.id === req.params.id);
    if (idx === -1) { res.status(404).json({ error: "Product not found" }); return; }
    list[idx] = { ...list[idx], ...(req.body as Partial<Product>), id: list[idx].id, updatedAt: new Date().toISOString() };
    writeData("products.json", list);
    res.json(list[idx]);
  } catch { res.status(500).json({ error: "Failed to update product" }); }
});

app.delete("/api/products/:id", auth, (req, res) => {
  try {
    const list = readData<Product[]>("products.json");
    if (!list.find(p => p.id === req.params.id)) { res.status(404).json({ error: "Product not found" }); return; }
    writeData("products.json", list.filter(p => p.id !== req.params.id));
    res.json({ ok: true });
  } catch { res.status(500).json({ error: "Failed to delete product" }); }
});

// ─── Categories ───────────────────────────────────────────────────────────────

app.get("/api/categories/all", auth, (_req, res) => {
  try { res.json(readData<Category[]>("categories.json")); }
  catch { res.status(500).json({ error: "Failed to load categories" }); }
});

app.get("/api/categories", (_req, res) => {
  try {
    res.json(
      readData<Category[]>("categories.json")
        .filter(c => c.status === "active")
        .sort((a, b) => a.order - b.order)
    );
  } catch { res.status(500).json({ error: "Failed to load categories" }); }
});

app.post("/api/categories", auth, (req, res) => {
  try {
    const list = readData<Category[]>("categories.json");
    const b = req.body as Partial<Category>;
    const item: Category = {
      id:          `cat-${crypto.randomBytes(4).toString("hex")}`,
      name:        b.name ?? "",
      slug:        b.slug ?? (b.name ?? "").toLowerCase().replace(/\s+/g, "-"),
      description: b.description ?? "",
      image:       b.image ?? "",
      status:      b.status ?? "active",
      order:       b.order ?? list.length + 1,
      createdAt:   new Date().toISOString(),
    };
    list.push(item);
    writeData("categories.json", list);
    res.status(201).json(item);
  } catch { res.status(500).json({ error: "Failed to create category" }); }
});

app.put("/api/categories/:id", auth, (req, res) => {
  try {
    const list = readData<Category[]>("categories.json");
    const idx  = list.findIndex(c => c.id === req.params.id);
    if (idx === -1) { res.status(404).json({ error: "Category not found" }); return; }
    list[idx] = { ...list[idx], ...(req.body as Partial<Category>), id: list[idx].id };
    writeData("categories.json", list);
    res.json(list[idx]);
  } catch { res.status(500).json({ error: "Failed to update category" }); }
});

app.delete("/api/categories/:id", auth, (req, res) => {
  try {
    const list = readData<Category[]>("categories.json");
    if (!list.find(c => c.id === req.params.id)) { res.status(404).json({ error: "Category not found" }); return; }
    writeData("categories.json", list.filter(c => c.id !== req.params.id));
    res.json({ ok: true });
  } catch { res.status(500).json({ error: "Failed to delete category" }); }
});

// ─── Reviews ──────────────────────────────────────────────────────────────────

app.get("/api/reviews/all", auth, (_req, res) => {
  try { res.json(readData<Review[]>("reviews.json")); }
  catch { res.status(500).json({ error: "Failed to load reviews" }); }
});

app.get("/api/reviews", (req, res) => {
  try {
    const q = req.query as Record<string, string>;
    let list = readData<Review[]>("reviews.json").filter(r => r.isApproved);
    if (q.featured === "true") list = list.filter(r => r.isFeatured);
    if (q.productId)           list = list.filter(r => r.productId === q.productId);
    res.json(list);
  } catch { res.status(500).json({ error: "Failed to load reviews" }); }
});

app.post("/api/reviews", auth, (req, res) => {
  try {
    const list = readData<Review[]>("reviews.json");
    const b = req.body as Partial<Review>;
    const item: Review = {
      id:            `rev-${crypto.randomBytes(4).toString("hex")}`,
      productId:     b.productId ?? null,
      customerName:  b.customerName ?? "",
      customerCity:  b.customerCity ?? "",
      rating:        Number(b.rating) || 5,
      text:          b.text ?? "",
      customerImage: b.customerImage ?? null,
      isApproved:    Boolean(b.isApproved),
      isFeatured:    Boolean(b.isFeatured),
      createdAt:     new Date().toISOString(),
    };
    list.push(item);
    writeData("reviews.json", list);
    res.status(201).json(item);
  } catch { res.status(500).json({ error: "Failed to create review" }); }
});

app.put("/api/reviews/:id", auth, (req, res) => {
  try {
    const list = readData<Review[]>("reviews.json");
    const idx  = list.findIndex(r => r.id === req.params.id);
    if (idx === -1) { res.status(404).json({ error: "Review not found" }); return; }
    list[idx] = { ...list[idx], ...(req.body as Partial<Review>), id: list[idx].id };
    writeData("reviews.json", list);
    res.json(list[idx]);
  } catch { res.status(500).json({ error: "Failed to update review" }); }
});

app.delete("/api/reviews/:id", auth, (req, res) => {
  try {
    const list = readData<Review[]>("reviews.json");
    if (!list.find(r => r.id === req.params.id)) { res.status(404).json({ error: "Review not found" }); return; }
    writeData("reviews.json", list.filter(r => r.id !== req.params.id));
    res.json({ ok: true });
  } catch { res.status(500).json({ error: "Failed to delete review" }); }
});

// ─── Settings ─────────────────────────────────────────────────────────────────

app.get("/api/settings", (_req, res) => {
  try { res.json(readData<Settings>("settings.json")); }
  catch { res.status(500).json({ error: "Failed to load settings" }); }
});

app.put("/api/settings", auth, (req, res) => {
  try {
    const updated: Settings = { ...readData<Settings>("settings.json"), ...(req.body as Partial<Settings>) };
    writeData("settings.json", updated);
    res.json(updated);
  } catch { res.status(500).json({ error: "Failed to update settings" }); }
});

// ─── Homepage ─────────────────────────────────────────────────────────────────

app.get("/api/homepage", (_req, res) => {
  try { res.json(readData<HomepageConfig>("homepage.json")); }
  catch { res.status(500).json({ error: "Failed to load homepage config" }); }
});

app.put("/api/homepage", auth, (req, res) => {
  try {
    const updated = { ...readData<HomepageConfig>("homepage.json"), ...(req.body as Partial<HomepageConfig>) };
    writeData("homepage.json", updated);
    res.json(updated);
  } catch { res.status(500).json({ error: "Failed to update homepage config" }); }
});

// ─── Upload ───────────────────────────────────────────────────────────────────

app.post("/api/upload", auth, upload.single("file"), (req, res) => {
  try {
    if (!req.file) { res.status(400).json({ error: "No file uploaded" }); return; }
    const folder = ["products", "categories", "banners", "reviews"].includes(req.body?.folder)
      ? (req.body.folder as string)
      : "products";
    const ext      = path.extname(req.file.originalname) || ".jpg";
    const filename = `${Date.now()}-${crypto.randomBytes(4).toString("hex")}${ext}`;
    const destDir  = path.join(UPLOADS_DIR, folder);
    fs.mkdirSync(destDir, { recursive: true });
    const destPath = path.join(destDir, filename);
    fs.copyFileSync(req.file.path, destPath);
    try { fs.unlinkSync(req.file.path); } catch {}
    const url = `/uploads/${folder}/${filename}`;
    res.json({ url, thumbUrl: url, mediumUrl: url, filename, size: req.file.size });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Upload failed" });
  }
});

// ─── 404 + global error handler ───────────────────────────────────────────────

app.use("/api", (_req, res) => res.status(404).json({ error: "API route not found" }));

// eslint-disable-next-line @typescript-eslint/no-unused-vars
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  console.error("[api error]", err);
  if (!res.headersSent) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Internal server error" });
  }
});

export default app;
