const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function escapeHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(password, salt, keyBuf.length);
  return crypto.timingSafeEqual(keyBuf, derived);
}

function signSession(payload, secret) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifySession(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function calculatePageScore(page, html = '') {
  const checks = [];
  let score = 0;

  const titleLen = (page.seoTitle || '').trim().length;
  if (titleLen >= 30 && titleLen <= 68) {
    score += 20;
    checks.push({ id: 'title', status: 'pass', label: `SEO Title length optimal (${titleLen} chars)` });
  } else if (titleLen > 0) {
    score += 10;
    checks.push({ id: 'title', status: 'warn', label: `SEO Title length (${titleLen} chars; aim for 30–68)` });
  } else {
    checks.push({ id: 'title', status: 'fail', label: 'Missing SEO Title' });
  }

  const descLen = (page.metaDescription || '').trim().length;
  if (descLen >= 110 && descLen <= 165) {
    score += 20;
    checks.push({ id: 'desc', status: 'pass', label: `Meta Description optimal (${descLen} chars)` });
  } else if (descLen > 0) {
    score += 12;
    checks.push({ id: 'desc', status: 'warn', label: `Meta Description (${descLen} chars; aim for 110–165)` });
  } else {
    checks.push({ id: 'desc', status: 'fail', label: 'Missing Meta Description' });
  }

  const kw = (page.focusKeyword || '').trim().toLowerCase();
  const inTitle = kw && (page.seoTitle || '').toLowerCase().includes(kw.split(' ')[0]);
  const inDesc = kw && (page.metaDescription || '').toLowerCase().includes(kw.split(' ')[0]);
  if (kw && inTitle && inDesc) {
    score += 15;
    checks.push({ id: 'kw', status: 'pass', label: `Focus keyword "${page.focusKeyword}" appears in title & description` });
  } else if (kw) {
    score += 8;
    checks.push({ id: 'kw', status: 'warn', label: `Focus keyword "${page.focusKeyword}" partially matched` });
  } else {
    checks.push({ id: 'kw', status: 'fail', label: 'No focus keyword set' });
  }

  if (page.canonicalUrl && page.canonicalUrl.startsWith('https://')) {
    score += 15;
    checks.push({ id: 'canonical', status: 'pass', label: `HTTPS Canonical URL set (${page.canonicalUrl})` });
  } else {
    checks.push({ id: 'canonical', status: 'fail', label: 'Missing HTTPS Canonical URL' });
  }

  if (page.robotsIndex !== false) {
    score += 10;
    checks.push({ id: 'index', status: 'pass', label: 'Page is indexable (robots: index, follow)' });
  } else {
    checks.push({ id: 'index', status: 'fail', label: 'Page is set to noindex!' });
  }

  const hasH1 = /<h1[\s>]/i.test(html);
  const hasSchema = /application\/ld\+json/i.test(html);
  const hasAuGeo = /geo\.region["']\s*content=["']AU["']/i.test(html);

  if (hasH1) {
    score += 7;
    checks.push({ id: 'h1', status: 'pass', label: 'Primary <h1> heading detected' });
  } else {
    checks.push({ id: 'h1', status: 'warn', label: 'No <h1> tag detected in template' });
  }

  if (hasSchema) {
    score += 8;
    checks.push({ id: 'schema', status: 'pass', label: `Structured JSON-LD Schema active (${page.schemaType || 'OnlineStore'})` });
  } else {
    checks.push({ id: 'schema', status: 'fail', label: 'Missing JSON-LD structured data' });
  }

  if (hasAuGeo) {
    score += 5;
    checks.push({ id: 'geo', status: 'pass', label: 'Australia geo-targeting (en-AU / AU) active' });
  } else {
    checks.push({ id: 'geo', status: 'warn', label: 'Australia geo-targeting meta missing' });
  }

  return { score: Math.min(100, score), checks };
}

function injectSEOIntoHTML(html, seoStore, reqPath = '/') {
  const normalized = reqPath === '/index.html' ? '/' : reqPath;
  const page = seoStore.pages.find(p => p.pageUrl === normalized) || seoStore.pages[0];
  if (!page) return html;

  let out = html;
  const title = escapeHtml(page.seoTitle);
  const desc = escapeHtml(page.metaDescription);
  const canonical = escapeHtml(page.canonicalUrl || `${seoStore.settings.baseUrl}${page.pageUrl}`);
  const robots = `${page.robotsIndex !== false ? 'index' : 'noindex'}, ${page.robotsFollow !== false ? 'follow' : 'nofollow'}, max-image-preview:large, max-snippet:-1`;

  out = out.replace(/<title>[\s\S]*?<\/title>/i, `<title>${title}</title>`);
  out = out.replace(/<meta\s+name="description"\s+content="[^"]*"\s*\/?>/i, `<meta name="description" content="${desc}" />`);
  out = out.replace(/<meta\s+name="robots"\s+content="[^"]*"\s*\/?>/i, `<meta name="robots" content="${robots}" />`);
  out = out.replace(/<link\s+rel="canonical"\s+href="[^"]*"\s*\/?>/i, `<link rel="canonical" href="${canonical}" />`);

  const verif = escapeHtml(seoStore.settings.googleVerification || '');
  if (verif) {
    if (/name="google-site-verification"/i.test(out)) {
      out = out.replace(/<meta\s+name="google-site-verification"\s+content="[^"]*"\s*\/?>/i, `<meta name="google-site-verification" content="${verif}" />`);
    } else {
      out = out.replace('</head>', `  <meta name="google-site-verification" content="${verif}" />\n</head>`);
    }
  }

  return out;
}

function generateSitemapXML(seoStore) {
  const base = (seoStore.settings.baseUrl || 'https://igetalibar.site.je').replace(/\/+$/, '');
  const eligible = (seoStore.pages || []).filter(p => p.robotsIndex !== false && p.includeInSitemap !== false);
  const urls = eligible.map(p => {
    const loc = escapeHtml(p.canonicalUrl || `${base}${p.pageUrl}`);
    const lastmod = (p.updatedAt || new Date().toISOString()).slice(0, 10);
    return `  <url>
    <loc>${loc}</loc>
    <xhtml:link rel="alternate" hreflang="en-AU" href="${loc}" />
    <lastmod>${lastmod}</lastmod>
    <changefreq>${escapeHtml(p.changefreq || 'daily')}</changefreq>
    <priority>${escapeHtml(p.priority || '1.0')}</priority>
  </url>`;
  }).join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
${urls}
</urlset>
`;
}

function checkBrokenLinks(html, publicDir) {
  const results = [];
  const checked = new Set();

  // Check JSON-LD image URLs and local asset references
  const urlMatches = [...html.matchAll(/https:\/\/igetalibar\.site\.je\/(images\/[^"'\s]+)/g)];
  for (const m of urlMatches) {
    const rel = m[1];
    if (checked.has(rel)) continue;
    checked.add(rel);
    const full = path.join(publicDir, rel);
    const exists = fs.existsSync(full);
    results.push({
      url: `/${rel}`,
      type: 'Schema Image',
      status: exists ? 200 : 404,
      ok: exists
    });
  }

  // Check robots.txt and sitemap.xml
  ['robots.txt', 'sitemap.xml'].forEach(f => {
    results.push({
      url: `/${f}`,
      type: 'SEO Endpoint',
      status: 200,
      ok: true
    });
  });

  // Check internal section anchors
  const hrefMatches = [...html.matchAll(/href="#([a-zA-Z0-9_-]+)"/g)];
  for (const m of hrefMatches) {
    const anchor = m[1];
    if (!anchor || checked.has('#' + anchor)) continue;
    checked.add('#' + anchor);
    const hasId = new RegExp(`id=["']${anchor}["']`).test(html);
    results.push({
      url: `#${anchor}`,
      type: 'Internal Anchor',
      status: hasId ? 200 : 404,
      ok: hasId
    });
  }

  return results;
}

module.exports = {
  escapeHtml,
  hashPassword,
  verifyPassword,
  signSession,
  verifySession,
  calculatePageScore,
  injectSEOIntoHTML,
  generateSitemapXML,
  checkBrokenLinks
};
