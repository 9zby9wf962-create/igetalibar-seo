const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const seoEngine = fs.existsSync(path.join(__dirname, 'seoEngine.js'))
  ? require('./seoEngine')
  : require('./seo/seoEngine');

const app = express();
const PORT = process.env.PORT || 3000;

function pickPath(...candidates) {
  for (const c of candidates) {
    const p = path.join(__dirname, c);
    if (fs.existsSync(p)) return p;
  }
  return path.join(__dirname, candidates[0]);
}

const DB_PATH = pickPath('store.json', 'data/store.json');
const SEO_DB_PATH = pickPath('seo_store.json', 'data/seo_store.json');
const INDEX_HTML_PATH = pickPath('index.html', 'public/index.html');
const SEO_DASH_PATH = pickPath('seo_dashboard.html', 'public/admin/seo/index.html');
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname;

app.use(express.json({ limit: '2mb' }));

function readDB() {
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}
function writeDB(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}
function readSEO() {
  return JSON.parse(fs.readFileSync(SEO_DB_PATH, 'utf8'));
}
function writeSEO(data) {
  fs.writeFileSync(SEO_DB_PATH, JSON.stringify(data, null, 2));
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  raw.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}

function logSEOActivity(seo, actor, action, target, details) {
  seo.activityLogs = seo.activityLogs || [];
  seo.activityLogs.unshift({ id: Date.now(), actor, action, target, details, createdAt: new Date().toISOString() });
  if (seo.activityLogs.length > 100) seo.activityLogs = seo.activityLogs.slice(0, 100);
}

function createBackupSnapshot(seo, label, actor) {
  seo.backups = seo.backups || [];
  seo.backups.unshift({
    id: `bk_${Date.now()}`,
    label,
    createdBy: actor,
    createdAt: new Date().toISOString(),
    snapshot: {
      pages: seo.pages,
      keywords: seo.keywords,
      redirects: seo.redirects,
      robotsTxt: seo.robotsTxt,
      settings: { ...seo.settings, sessionSecret: undefined }
    }
  });
  if (seo.backups.length > 15) seo.backups = seo.backups.slice(0, 15);
}

function runScheduledSEOMonitor() {
  try {
    const seo = readSEO();
    const html = fs.existsSync(INDEX_HTML_PATH) ? fs.readFileSync(INDEX_HTML_PATH, 'utf8') : '';
    let totalScore = 0;
    let latestChecks = [];
    seo.pages.forEach((p, idx) => {
      const res = seoEngine.calculatePageScore(p, html);
      p.seoScore = res.score;
      totalScore += res.score;
      if (idx === 0) latestChecks = res.checks;
    });
    seo.lastAudit = {
      score: seo.pages.length ? Math.round(totalScore / seo.pages.length) : 0,
      checkedAt: new Date().toISOString(),
      checks: latestChecks
    };
    const linkResults = seoEngine.checkBrokenLinks(html, PUBLIC_DIR);
    seo.brokenLinks = { lastChecked: new Date().toISOString(), results: linkResults };
    writeSEO(seo);
  } catch (err) {
    console.error('Scheduled SEO monitor error:', err.message);
  }
}

app.use((req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/admin/')) return next();
  try {
    const seo = readSEO();
    const match = (seo.redirects || []).find(r => r.enabled !== false && r.sourcePath === req.path);
    if (match && match.targetUrl && match.targetUrl !== req.path) {
      match.hits = (match.hits || 0) + 1;
      writeSEO(seo);
      return res.redirect(match.statusCode === 302 ? 302 : 301, match.targetUrl);
    }
  } catch {}
  next();
});

app.get('/sitemap.xml', (req, res) => {
  res.setHeader('Content-Type', 'application/xml; charset=utf-8');
  res.send(seoEngine.generateSitemapXML(readSEO()));
});

app.get('/robots.txt', (req, res) => {
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(readSEO().robotsTxt || 'User-agent: *\nAllow: /\n');
});

app.get(['/admin/seo', '/admin/seo/'], (req, res) => {
  res.sendFile(SEO_DASH_PATH);
});

app.get(['/', '/index.html'], (req, res) => {
  const seo = readSEO();
  const rawHtml = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
  const injected = seoEngine.injectSEOIntoHTML(rawHtml, seo, req.path);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.send(injected);
});

app.use(express.static(PUBLIC_DIR, { maxAge: '1d', etag: true }));

function requireSEOAdmin(req, res, next) {
  const seo = readSEO();
  const cookies = parseCookies(req);
  const session = seoEngine.verifySession(cookies.seo_session, seo.settings.sessionSecret);
  if (!session) return res.status(401).json({ error: 'Unauthorized: Please log in' });
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    if (!req.headers['x-csrf-token'] || req.headers['x-csrf-token'] !== session.csrf) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token' });
    }
  }
  req.seoAdmin = session;
  next();
}

app.post('/api/seo/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const seo = readSEO();
  if (!email || !password || email !== seo.admin.email || !seoEngine.verifyPassword(password, seo.admin.passwordHash)) {
    return res.status(401).json({ error: 'Invalid admin email or password' });
  }
  const csrf = crypto.randomBytes(24).toString('hex');
  const token = seoEngine.signSession({ email: seo.admin.email, role: seo.admin.role, csrf, exp: Date.now() + 43200000 }, seo.settings.sessionSecret);
  logSEOActivity(seo, seo.admin.email, 'ADMIN_LOGIN', 'Dashboard', 'Signed into 24/7 SEO Manager');
  writeSEO(seo);
  res.setHeader('Set-Cookie', `seo_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200`);
  res.json({ ok: true, email: seo.admin.email, csrfToken: csrf });
});

app.post('/api/seo/auth/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'seo_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/seo/auth/me', requireSEOAdmin, (req, res) => {
  res.json({ email: req.seoAdmin.email, role: req.seoAdmin.role, csrfToken: req.seoAdmin.csrf });
});

app.get('/api/seo/overview', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  res.json({
    settings: { ...seo.settings, sessionSecret: undefined },
    pages: seo.pages,
    keywords: seo.keywords,
    redirects: seo.redirects,
    robotsTxt: seo.robotsTxt,
    brokenLinks: seo.brokenLinks,
    lastAudit: seo.lastAudit,
    activityLogs: seo.activityLogs,
    backups: (seo.backups || []).map(b => ({ id: b.id, label: b.label, createdBy: b.createdBy, createdAt: b.createdAt })),
    sitemapXml: seoEngine.generateSitemapXML(seo)
  });
});

app.post('/api/seo/pages', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  const body = req.body || {};
  const pageUrl = String(body.pageUrl || '').trim();
  if (!pageUrl.startsWith('/')) return res.status(400).json({ error: 'Page URL must start with /' });
  if (seo.settings.protectSitewideNoindex && pageUrl === '/' && body.robotsIndex === false && !body.confirmNoindex) {
    return res.status(400).json({ error: 'Site-wide noindex protection: Cannot set homepage (/) to noindex.' });
  }
  createBackupSnapshot(seo, `Auto-backup before updating ${pageUrl}`, req.seoAdmin.email);
  const html = fs.existsSync(INDEX_HTML_PATH) ? fs.readFileSync(INDEX_HTML_PATH, 'utf8') : '';
  const idx = seo.pages.findIndex(p => p.id === body.id || p.pageUrl === pageUrl);
  const record = {
    id: body.id || `pg_${Date.now()}`,
    pageUrl,
    seoTitle: String(body.seoTitle || '').slice(0, 255),
    metaDescription: String(body.metaDescription || '').slice(0, 500),
    focusKeyword: String(body.focusKeyword || '').slice(0, 255),
    canonicalUrl: String(body.canonicalUrl || `${seo.settings.baseUrl}${pageUrl}`).slice(0, 500),
    robotsIndex: body.robotsIndex !== false,
    robotsFollow: body.robotsFollow !== false,
    schemaType: String(body.schemaType || 'OnlineStore'),
    includeInSitemap: body.includeInSitemap !== false,
    priority: String(body.priority || '0.8'),
    changefreq: String(body.changefreq || 'weekly'),
    updatedAt: new Date().toISOString()
  };
  record.seoScore = seoEngine.calculatePageScore(record, html).score;
  if (idx >= 0) seo.pages[idx] = record;
  else seo.pages.push(record);
  logSEOActivity(seo, req.seoAdmin.email, 'UPDATE_PAGE_SEO', pageUrl, `Score ${record.seoScore}/100`);
  writeSEO(seo);
  res.json({ ok: true, page: record });
});

app.post('/api/seo/keywords', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  const { keyword, targetUrl = '/', region = 'AU', intent = 'Transactional', priority = 'High' } = req.body || {};
  if (!keyword || !String(keyword).trim()) return res.status(400).json({ error: 'Keyword required' });
  const item = { id: `kw_${Date.now()}`, keyword: String(keyword).trim(), targetUrl, region, intent, priority, clicks: 0, impressions: 0, position: null };
  seo.keywords.unshift(item);
  logSEOActivity(seo, req.seoAdmin.email, 'ADD_KEYWORD', item.keyword, `${region} · ${intent}`);
  writeSEO(seo);
  res.json({ ok: true, keyword: item });
});

app.delete('/api/seo/keywords/:id', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  seo.keywords = seo.keywords.filter(k => k.id !== req.params.id);
  logSEOActivity(seo, req.seoAdmin.email, 'DELETE_KEYWORD', req.params.id, 'Removed keyword');
  writeSEO(seo);
  res.json({ ok: true });
});

app.post('/api/seo/redirects', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  const { sourcePath, targetUrl, statusCode = 301 } = req.body || {};
  if (!sourcePath || !sourcePath.startsWith('/') || !targetUrl) return res.status(400).json({ error: 'Valid source path and target URL required' });
  const item = { id: `rd_${Date.now()}`, sourcePath: String(sourcePath).trim(), targetUrl: String(targetUrl).trim(), statusCode: Number(statusCode) === 302 ? 302 : 301, hits: 0, enabled: true, createdAt: new Date().toISOString() };
  seo.redirects.unshift(item);
  logSEOActivity(seo, req.seoAdmin.email, 'ADD_REDIRECT', `${item.sourcePath} -> ${item.targetUrl}`, `HTTP ${item.statusCode}`);
  writeSEO(seo);
  res.json({ ok: true, redirect: item });
});

app.delete('/api/seo/redirects/:id', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  seo.redirects = seo.redirects.filter(r => r.id !== req.params.id);
  logSEOActivity(seo, req.seoAdmin.email, 'DELETE_REDIRECT', req.params.id, 'Removed redirect');
  writeSEO(seo);
  res.json({ ok: true });
});

app.post('/api/seo/robots', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  createBackupSnapshot(seo, 'Before robots.txt update', req.seoAdmin.email);
  seo.robotsTxt = String((req.body || {}).robotsTxt || '');
  logSEOActivity(seo, req.seoAdmin.email, 'UPDATE_ROBOTS_TXT', '/robots.txt', 'Updated crawler rules');
  writeSEO(seo);
  res.json({ ok: true, robotsTxt: seo.robotsTxt });
});

app.post('/api/seo/audit/run', requireSEOAdmin, (req, res) => {
  runScheduledSEOMonitor();
  const seo = readSEO();
  logSEOActivity(seo, req.seoAdmin.email, 'RUN_AUDIT', 'Sitewide', `Score ${seo.lastAudit.score}/100`);
  writeSEO(seo);
  res.json({ ok: true, lastAudit: seo.lastAudit, brokenLinks: seo.brokenLinks });
});

app.post('/api/seo/backups/restore/:id', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  const bk = (seo.backups || []).find(b => b.id === req.params.id);
  if (!bk) return res.status(404).json({ error: 'Backup not found' });
  createBackupSnapshot(seo, 'Before restore', req.seoAdmin.email);
  seo.pages = bk.snapshot.pages;
  seo.keywords = bk.snapshot.keywords;
  seo.redirects = bk.snapshot.redirects;
  seo.robotsTxt = bk.snapshot.robotsTxt;
  logSEOActivity(seo, req.seoAdmin.email, 'RESTORE_BACKUP', bk.label, `Restored ${bk.id}`);
  writeSEO(seo);
  res.json({ ok: true });
});

app.post('/api/seo/settings', requireSEOAdmin, (req, res) => {
  const seo = readSEO();
  const b = req.body || {};
  createBackupSnapshot(seo, 'Before settings update', req.seoAdmin.email);
  if (b.baseUrl) seo.settings.baseUrl = String(b.baseUrl).replace(/\/+$/, '');
  if (b.googleVerification !== undefined) seo.settings.googleVerification = String(b.googleVerification).trim();
  if (b.protectSitewideNoindex !== undefined) seo.settings.protectSitewideNoindex = Boolean(b.protectSitewideNoindex);
  if (b.newPassword && String(b.newPassword).length >= 8) seo.admin.passwordHash = seoEngine.hashPassword(String(b.newPassword));
  logSEOActivity(seo, req.seoAdmin.email, 'UPDATE_SETTINGS', 'Global SEO Settings', 'Updated configuration');
  writeSEO(seo);
  res.json({ ok: true });
});

app.get('/api/health', (req, res) => res.json({ status: 'ok', seoRunning24x7: true }));
app.get('/api/orders', (req, res) => res.json(readDB().orders));
app.post('/api/orders', (req, res) => {
  const db = readDB();
  const order = { id: `ORD-${Math.floor(1000 + Math.random() * 9000)}`, ...req.body, status: 'Confirmed', createdAt: new Date().toISOString() };
  db.orders.unshift(order);
  writeDB(db);
  res.status(201).json(order);
});
app.post('/api/auth/register', (req, res) => {
  const db = readDB();
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  if (db.users.find(u => u.email === email)) return res.status(409).json({ error: 'User already exists' });
  db.users.push({ email, password, createdAt: new Date().toISOString() });
  writeDB(db);
  res.status(201).json({ email });
});
app.post('/api/auth/login', (req, res) => {
  const db = readDB();
  const { email, password } = req.body || {};
  const user = db.users.find(u => u.email === email && u.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  res.json({ email: user.email });
});
app.post('/api/contact', (req, res) => {
  const db = readDB();
  const inquiry = { id: Date.now(), ...req.body, recipient: db.contact.email, createdAt: new Date().toISOString() };
  db.inquiries.unshift(inquiry);
  writeDB(db);
  res.status(201).json({ received: true, inquiry });
});

runScheduledSEOMonitor();
setInterval(runScheduledSEOMonitor, 60 * 60 * 1000);

app.listen(PORT, () => {
  console.log(`IGETALIBAR + 24/7 SEO Manager running at http://localhost:${PORT}`);
});
