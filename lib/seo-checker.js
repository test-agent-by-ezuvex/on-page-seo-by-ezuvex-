import dns from "node:dns/promises";
import net from "node:net";

const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_AUX_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 12000;
const MAX_REDIRECTS = 5;
const USER_AGENT = "PureOnPageSEOChecker/3.0 (+https://vercel.app; on-page-only)";

const OFF_PAGE_BLOCKLIST = [
  "backlink",
  "backlinks",
  "referring domain",
  "referring domains",
  "domain authority",
  "page authority",
  "moz",
  "ahrefs",
  "semrush",
  "majestic",
  "spam score",
  "search volume",
  "keyword difficulty",
  "ranking",
  "rank tracking",
  "traffic estimate",
  "competitor backlink",
  "google search console"
];

export function getPurityPolicy() {
  return {
    name: "Pure On-Page / Content SEO Checker",
    version: "3.0.0",
    externalApiKeysRequired: false,
    thirdPartySeoDatabasesUsed: false,
    offPageMetricsUsed: false,
    backlinkChecksUsed: false,
    searchEngineScrapingUsed: false,
    dataSources: [
      "target page HTTP response",
      "target page final HTML",
      "target page visible text extracted from HTML",
      "same-origin robots.txt",
      "same-origin sitemap.xml"
    ],
    excludedData: [
      "backlinks",
      "referring domains",
      "domain authority",
      "page authority",
      "traffic estimate",
      "Google ranking",
      "keyword search volume",
      "keyword difficulty",
      "competitor off-page data"
    ]
  };
}

export function assertPureOnPageScope(text = "") {
  const lower = String(text).toLowerCase();
  const found = OFF_PAGE_BLOCKLIST.filter((term) => lower.includes(term));
  return {
    ok: found.length === 0,
    blockedTerms: found
  };
}

export function normalizeInputUrl(input) {
  if (!input || typeof input !== "string") {
    throw new Error("Please provide a URL.");
  }
  let raw = input.trim();
  if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Invalid URL format.");
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only http and https URLs are allowed.");
  }
  if (url.username || url.password) {
    throw new Error("URLs with username/password are not allowed.");
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    throw new Error("Only standard HTTP/HTTPS ports are allowed.");
  }
  url.hash = "";
  return url.toString();
}

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  return lower === "::1" || lower === "::" || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80:");
}

export function isPrivateAddress(ip) {
  if (net.isIP(ip) === 4) return isPrivateIPv4(ip);
  if (net.isIP(ip) === 6) return isPrivateIPv6(ip);
  return true;
}

async function validatePublicHost(hostname) {
  const host = hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test")
  ) {
    throw new Error("Private/local hostnames are blocked for safety.");
  }
  if (net.isIP(host)) {
    if (isPrivateAddress(host)) throw new Error("Private IP addresses are blocked for safety.");
    return;
  }
  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records.length) throw new Error("Could not resolve hostname.");
  for (const record of records) {
    if (isPrivateAddress(record.address)) {
      throw new Error("Hostname resolves to a private IP, blocked for safety.");
    }
  }
}

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || DEFAULT_TIMEOUT_MS);
  try {
    return await fetch(url, {
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "user-agent": USER_AGENT,
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
        "accept-language": "en-US,en;q=0.8"
      }
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function safeFetchText(inputUrl, options = {}) {
  const maxBytes = options.maxBytes || MAX_HTML_BYTES;
  let currentUrl = normalizeInputUrl(inputUrl);
  const redirects = [];
  const startedAt = Date.now();

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const parsed = new URL(currentUrl);
    await validatePublicHost(parsed.hostname);
    const response = await fetchWithTimeout(parsed.toString(), options);
    const status = response.status;
    const location = response.headers.get("location");

    if (status >= 300 && status < 400 && location) {
      const nextUrl = normalizeInputUrl(new URL(location, parsed).toString());
      redirects.push({ from: parsed.toString(), to: nextUrl, status });
      currentUrl = nextUrl;
      continue;
    }

    const contentType = response.headers.get("content-type") || "";
    const contentEncoding = response.headers.get("content-encoding") || "";
    const cacheControl = response.headers.get("cache-control") || "";
    const xRobotsTag = response.headers.get("x-robots-tag") || "";
    const arrayBuffer = await response.arrayBuffer();
    const bytes = arrayBuffer.byteLength;
    if (bytes > maxBytes) {
      throw new Error(`Response is too large. Limit is ${Math.round(maxBytes / 1024)}KB.`);
    }
    const text = Buffer.from(arrayBuffer).toString("utf8");
    return {
      requestedUrl: inputUrl,
      finalUrl: currentUrl,
      status,
      ok: response.ok,
      contentType,
      contentEncoding,
      cacheControl,
      xRobotsTag,
      html: text,
      bytes,
      loadTimeMs: Date.now() - startedAt,
      redirects
    };
  }
  throw new Error(`Too many redirects. Maximum allowed: ${MAX_REDIRECTS}.`);
}

function compactWhitespace(str = "") {
  return String(str).replace(/\s+/g, " ").trim();
}

function stripTags(str = "") {
  return decodeHtmlEntities(String(str).replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim();
}

function decodeHtmlEntities(str = "") {
  const map = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " "
  };
  return String(str).replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (_, entity) => {
    const lower = entity.toLowerCase();
    if (lower[0] === "#") {
      const code = lower[1] === "x" ? parseInt(lower.slice(2), 16) : parseInt(lower.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    }
    return Object.prototype.hasOwnProperty.call(map, lower) ? map[lower] : `&${entity};`;
  });
}

function getAttr(tag, attrName) {
  const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = String(tag).match(re);
  return decodeHtmlEntities(m ? (m[1] ?? m[2] ?? m[3] ?? "") : "");
}

function hasAttr(tag, attrName) {
  const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|\\s)${escaped}(?:\\s*=|\\s|>|/)`, "i").test(String(tag));
}

function findAll(html, regex) {
  const out = [];
  let match;
  const safeRegex = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
  while ((match = safeRegex.exec(html)) !== null) {
    out.push(match);
    if (match.index === safeRegex.lastIndex) safeRegex.lastIndex++;
  }
  return out;
}

function getTitle(html) {
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return match ? stripTags(match[1]) : "";
}

function getMetaTags(html) {
  return findAll(html, /<meta\b[^>]*>/gi).map((m) => {
    const tag = m[0];
    return {
      tag,
      name: getAttr(tag, "name").toLowerCase(),
      property: getAttr(tag, "property").toLowerCase(),
      httpEquiv: getAttr(tag, "http-equiv").toLowerCase(),
      content: compactWhitespace(getAttr(tag, "content")),
      charset: getAttr(tag, "charset")
    };
  });
}

function getLinks(html) {
  return findAll(html, /<link\b[^>]*>/gi).map((m) => {
    const tag = m[0];
    return {
      tag,
      rel: getAttr(tag, "rel").toLowerCase(),
      href: getAttr(tag, "href"),
      hreflang: getAttr(tag, "hreflang")
    };
  });
}

function getAnchors(html, baseUrl) {
  return findAll(html, /<a\b[^>]*>([\s\S]*?)<\/a>/gi).map((m) => {
    const tag = m[0];
    const href = getAttr(tag, "href");
    const text = stripTags(m[1]);
    const target = getAttr(tag, "target");
    const rel = getAttr(tag, "rel").toLowerCase();
    let absolute = "";
    let type = "invalid";
    try {
      if (href && !href.startsWith("javascript:") && !href.startsWith("mailto:") && !href.startsWith("tel:")) {
        absolute = new URL(href, baseUrl).toString();
        type = new URL(absolute).hostname === new URL(baseUrl).hostname ? "internal" : "external";
      } else if (href?.startsWith("mailto:")) type = "email";
      else if (href?.startsWith("tel:")) type = "phone";
      else if (href?.startsWith("#")) type = "fragment";
    } catch {
      type = "invalid";
    }
    return { tag, href, absolute, text, type, target, rel };
  });
}

function getHeadings(html) {
  return findAll(html, /<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi).map((m) => ({
    level: Number(m[1]),
    text: stripTags(m[2])
  })).filter((h) => h.text.length > 0);
}

function getImages(html, baseUrl) {
  return findAll(html, /<img\b[^>]*>/gi).map((m) => {
    const tag = m[0];
    const src = getAttr(tag, "src") || getAttr(tag, "data-src") || getAttr(tag, "srcset");
    let absolute = "";
    try { if (src) absolute = new URL(src.split(/\s|,/)[0], baseUrl).toString(); } catch {}
    return {
      tag,
      src,
      absolute,
      alt: getAttr(tag, "alt"),
      loading: getAttr(tag, "loading").toLowerCase(),
      width: getAttr(tag, "width"),
      height: getAttr(tag, "height"),
      decoding: getAttr(tag, "decoding").toLowerCase()
    };
  });
}

function getScripts(html) {
  return findAll(html, /<script\b[^>]*>([\s\S]*?)<\/script>/gi).map((m) => {
    const tagStart = m[0].match(/<script\b[^>]*>/i)?.[0] || "";
    return {
      tag: tagStart,
      type: getAttr(tagStart, "type").toLowerCase(),
      src: getAttr(tagStart, "src"),
      content: m[1] || "",
      async: hasAttr(tagStart, "async"),
      defer: hasAttr(tagStart, "defer")
    };
  });
}

function getVisibleText(html) {
  let text = String(html)
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg\b[\s\S]*?<\/svg>/gi, " ")
    .replace(/<[^>]+>/g, " ");
  return decodeHtmlEntities(text).replace(/\s+/g, " ").trim();
}

function countWords(text) {
  const words = String(text).toLowerCase().match(/[a-z0-9]+(?:[-'][a-z0-9]+)?|[\u0980-\u09FF]+/gi);
  return words ? words.length : 0;
}

function keywordStats(keyword, fields) {
  const clean = compactWhitespace(keyword).toLowerCase();
  if (!clean) return null;
  const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const phraseRe = new RegExp(escaped, "gi");
  const wordRe = new RegExp(`\\b${escaped}\\b`, "gi");
  const inTitle = phraseRe.test(fields.title.toLowerCase());
  const inMeta = phraseRe.test(fields.metaDescription.toLowerCase());
  const inH1 = fields.h1s.some((h) => phraseRe.test(h.text.toLowerCase()));
  const inUrl = fields.url.toLowerCase().includes(clean.replace(/\s+/g, "-")) || fields.url.toLowerCase().includes(clean.replace(/\s+/g, ""));
  const body = fields.visibleText.toLowerCase();
  const bodyMatches = body.match(clean.includes(" ") ? phraseRe : wordRe) || [];
  const words = Math.max(1, fields.wordCount);
  return {
    keyword: clean,
    inTitle,
    inMeta,
    inH1,
    inUrl,
    bodyOccurrences: bodyMatches.length,
    density: Number(((bodyMatches.length / words) * 100).toFixed(2))
  };
}

function getReadability(text, wordCount) {
  const sentences = Math.max(1, (String(text).match(/[.!?।]+/g) || []).length);
  const avgWordsPerSentence = Number((wordCount / sentences).toFixed(1));
  return {
    sentenceCount: sentences,
    avgWordsPerSentence,
    simpleAssessment: avgWordsPerSentence <= 22 ? "easy_to_scan" : avgWordsPerSentence <= 30 ? "moderate" : "hard_to_scan"
  };
}

function statusFrom(pass, warn = false) {
  if (pass) return "pass";
  return warn ? "warning" : "fail";
}

function addCheck(checks, issues, item) {
  const normalized = {
    id: item.id,
    category: item.category,
    label: item.label,
    status: item.status,
    score: item.score || 0,
    maxScore: item.maxScore || 0,
    message: item.message,
    evidence: item.evidence || null,
    recommendation: item.recommendation || null,
    source: item.source || "page-html"
  };
  checks.push(normalized);
  if (normalized.status !== "pass") issues.push(normalized);
}

function extractFirstMeta(metaTags, key, type = "name") {
  return metaTags.find((m) => m[type] === key)?.content || "";
}

function getHtmlLang(html) {
  const match = html.match(/<html\b[^>]*>/i);
  return match ? getAttr(match[0], "lang") : "";
}

function getCanonical(links) {
  return links.find((l) => l.rel.split(/\s+/).includes("canonical"))?.href || "";
}

function getHreflangs(links) {
  return links.filter((l) => l.rel.split(/\s+/).includes("alternate") && l.hreflang);
}

function getSchemaItems(html, scripts) {
  const jsonLd = scripts.filter((s) => s.type === "application/ld+json");
  const microdataCount = findAll(html, /\sitemscope(?:\s|>|=)/gi).length;
  const rdfaCount = findAll(html, /\stypeof\s*=/gi).length;
  const types = [];
  for (const script of jsonLd) {
    try {
      const parsed = JSON.parse(script.content.trim());
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        if (item && typeof item === "object") {
          if (item["@type"]) types.push(String(item["@type"]));
          if (Array.isArray(item["@graph"])) {
            for (const graphItem of item["@graph"]) if (graphItem?.["@type"]) types.push(String(graphItem["@type"]));
          }
        }
      }
    } catch {
      types.push("invalid-json-ld");
    }
  }
  return { jsonLdCount: jsonLd.length, microdataCount, rdfaCount, types: [...new Set(types)] };
}

function classifySeverity(status, maxScore) {
  if (status === "pass") return "ok";
  if (maxScore >= 8) return "high";
  if (maxScore >= 5) return "medium";
  return "low";
}

function finalizeReport(report) {
  const totalMax = report.checks.reduce((sum, c) => sum + c.maxScore, 0);
  const total = report.checks.reduce((sum, c) => sum + c.score, 0);
  const score = totalMax ? Math.round((total / totalMax) * 100) : 0;
  const high = report.issues.filter((i) => classifySeverity(i.status, i.maxScore) === "high").length;
  const medium = report.issues.filter((i) => classifySeverity(i.status, i.maxScore) === "medium").length;
  const low = report.issues.filter((i) => classifySeverity(i.status, i.maxScore) === "low").length;
  const categories = {};
  for (const check of report.checks) {
    const key = check.category || "general";
    if (!categories[key]) categories[key] = { category: key, earned: 0, possible: 0, checks: 0, issues: 0, percentage: 0 };
    categories[key].earned += Number(check.score || 0);
    categories[key].possible += Number(check.maxScore || 0);
    categories[key].checks += 1;
    if (check.status !== "pass" && check.status !== "info") categories[key].issues += 1;
  }
  for (const item of Object.values(categories)) {
    item.earned = Number(item.earned.toFixed(2));
    item.possible = Number(item.possible.toFixed(2));
    item.percentage = item.possible ? Math.round((item.earned / item.possible) * 100) : 0;
  }
  const deductions = report.checks
    .filter((check) => Number(check.score || 0) < Number(check.maxScore || 0))
    .map((check) => ({
      id: check.id,
      category: check.category,
      label: check.label,
      status: check.status,
      lostPoints: Number((Number(check.maxScore || 0) - Number(check.score || 0)).toFixed(2)),
      possible: Number(check.maxScore || 0),
      message: check.message,
      recommendation: check.recommendation || "",
      evidence: check.evidence || "",
      source: check.source || ""
    }))
    .sort((a, b) => b.lostPoints - a.lostPoints);
  const topReasons = deductions.slice(0, 8);
  return {
    ...report,
    score,
    grade: score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F",
    issueSummary: { total: report.issues.length, high, medium, low },
    scoreBreakdown: {
      earned: Number(total.toFixed(2)),
      possible: Number(totalMax.toFixed(2)),
      percentage: score,
      categories: Object.values(categories).sort((a, b) => a.category.localeCompare(b.category)),
      deductions,
      topReasons
    },
    checks: report.checks.map((c) => ({ ...c, severity: classifySeverity(c.status, c.maxScore) })),
    issues: report.issues.map((c) => ({ ...c, severity: classifySeverity(c.status, c.maxScore) }))
  };
}

export function analyzePage(input) {
  const html = String(input.html || "");
  const url = input.finalUrl || input.url;
  const urlObj = new URL(url);
  const title = getTitle(html);
  const metaTags = getMetaTags(html);
  const links = getLinks(html);
  const anchors = getAnchors(html, url);
  const headings = getHeadings(html);
  const images = getImages(html, url);
  const scripts = getScripts(html);
  const visibleText = getVisibleText(html);
  const wordCount = countWords(visibleText);
  const htmlBytes = input.htmlBytes || Buffer.byteLength(html, "utf8");
  const metaDescription = extractFirstMeta(metaTags, "description");
  const metaRobots = extractFirstMeta(metaTags, "robots") || extractFirstMeta(metaTags, "googlebot");
  const viewport = extractFirstMeta(metaTags, "viewport");
  const charsetMeta = metaTags.find((m) => m.charset)?.charset || metaTags.find((m) => m.httpEquiv === "content-type")?.content || "";
  const canonical = getCanonical(links);
  const h1s = headings.filter((h) => h.level === 1);
  const h2s = headings.filter((h) => h.level === 2);
  const h3s = headings.filter((h) => h.level === 3);
  const internalLinks = anchors.filter((a) => a.type === "internal");
  const externalLinks = anchors.filter((a) => a.type === "external");
  const emptyAnchors = anchors.filter((a) => ["internal", "external"].includes(a.type) && !a.text);
  const blankExternalUnsafe = anchors.filter((a) => a.type === "external" && a.target === "_blank" && !/noopener|noreferrer/.test(a.rel));
  const imagesMissingAlt = images.filter((img) => !img.alt && img.alt !== "");
  const decorativeImages = images.filter((img) => img.alt === "");
  const lazyImages = images.filter((img) => img.loading === "lazy");
  const imagesMissingSize = images.filter((img) => !img.width || !img.height);
  const jsWithoutAsyncDefer = scripts.filter((s) => s.src && !s.async && !s.defer);
  const schema = getSchemaItems(html, scripts);
  const ogTags = metaTags.filter((m) => m.property.startsWith("og:"));
  const twitterTags = metaTags.filter((m) => m.name.startsWith("twitter:"));
  const hreflangs = getHreflangs(links);
  const keyword = keywordStats(input.keyword || "", { title, metaDescription, h1s, url, visibleText, wordCount });
  const readability = getReadability(visibleText, wordCount);
  const contentRatio = htmlBytes ? Number(((Buffer.byteLength(visibleText, "utf8") / htmlBytes) * 100).toFixed(2)) : 0;
  const checks = [];
  const issues = [];
  const add = (item) => addCheck(checks, issues, item);

  add({
    id: "http-status",
    category: "technical",
    label: "HTTP status",
    status: input.ok ? "pass" : "fail",
    score: input.ok ? 6 : 0,
    maxScore: 6,
    message: input.ok ? `Page returned ${input.status}.` : `Page returned ${input.status}.`,
    evidence: `status=${input.status}, finalUrl=${url}`,
    recommendation: input.ok ? null : "Fix the page so it returns a successful 2xx HTTP status.",
    source: "http-response"
  });

  add({
    id: "https",
    category: "technical",
    label: "HTTPS",
    status: urlObj.protocol === "https:" ? "pass" : "warning",
    score: urlObj.protocol === "https:" ? 5 : 0,
    maxScore: 5,
    message: urlObj.protocol === "https:" ? "Page uses HTTPS." : "Page is not using HTTPS.",
    evidence: urlObj.protocol,
    recommendation: urlObj.protocol === "https:" ? null : "Use HTTPS for trust, privacy, and browser compatibility.",
    source: "final-url"
  });

  add({
    id: "redirect-chain",
    category: "technical",
    label: "Redirect chain",
    status: (input.redirects || []).length <= 1 ? "pass" : "warning",
    score: (input.redirects || []).length <= 1 ? 4 : 1,
    maxScore: 4,
    message: `${(input.redirects || []).length} redirect(s) detected.`,
    evidence: JSON.stringify(input.redirects || []),
    recommendation: (input.redirects || []).length <= 1 ? null : "Reduce redirects to make crawling and loading cleaner.",
    source: "http-response"
  });

  add({
    id: "title-exists",
    category: "metadata",
    label: "Title tag exists",
    status: title ? "pass" : "fail",
    score: title ? 8 : 0,
    maxScore: 8,
    message: title ? "Title tag found." : "Title tag is missing.",
    evidence: title || "No <title> tag found.",
    recommendation: title ? null : "Add one clear, page-specific title tag.",
    source: "page-html"
  });

  add({
    id: "title-length",
    category: "metadata",
    label: "Title length",
    status: title.length >= 30 && title.length <= 65 ? "pass" : title ? "warning" : "fail",
    score: title.length >= 30 && title.length <= 65 ? 6 : title ? 2 : 0,
    maxScore: 6,
    message: title ? `Title length is ${title.length} characters.` : "No title length available.",
    evidence: title,
    recommendation: title.length >= 30 && title.length <= 65 ? null : "Aim for a concise descriptive title around 30-65 characters.",
    source: "page-html"
  });

  add({
    id: "meta-description-exists",
    category: "metadata",
    label: "Meta description exists",
    status: metaDescription ? "pass" : "fail",
    score: metaDescription ? 7 : 0,
    maxScore: 7,
    message: metaDescription ? "Meta description found." : "Meta description is missing.",
    evidence: metaDescription || "No meta description tag found.",
    recommendation: metaDescription ? null : "Add a unique description that summarizes the page content.",
    source: "page-html"
  });

  add({
    id: "meta-description-length",
    category: "metadata",
    label: "Meta description length",
    status: metaDescription.length >= 70 && metaDescription.length <= 170 ? "pass" : metaDescription ? "warning" : "fail",
    score: metaDescription.length >= 70 && metaDescription.length <= 170 ? 5 : metaDescription ? 2 : 0,
    maxScore: 5,
    message: metaDescription ? `Description length is ${metaDescription.length} characters.` : "No meta description length available.",
    evidence: metaDescription,
    recommendation: metaDescription.length >= 70 && metaDescription.length <= 170 ? null : "Use a natural page summary around 70-170 characters.",
    source: "page-html"
  });

  add({
    id: "h1-exists",
    category: "content",
    label: "H1 exists",
    status: h1s.length > 0 ? "pass" : "fail",
    score: h1s.length > 0 ? 7 : 0,
    maxScore: 7,
    message: `${h1s.length} H1 heading(s) found.`,
    evidence: h1s.map((h) => h.text).join(" | ") || "No H1 found.",
    recommendation: h1s.length > 0 ? null : "Add one visible H1 that explains the main topic.",
    source: "visible-content"
  });

  add({
    id: "single-h1",
    category: "content",
    label: "Single primary H1",
    status: h1s.length === 1 ? "pass" : h1s.length > 1 ? "warning" : "fail",
    score: h1s.length === 1 ? 4 : h1s.length > 1 ? 2 : 0,
    maxScore: 4,
    message: h1s.length === 1 ? "One H1 found." : `${h1s.length} H1 headings found.`,
    evidence: h1s.map((h) => h.text).join(" | ") || "No H1 found.",
    recommendation: h1s.length === 1 ? null : "Keep one clear primary H1 when possible.",
    source: "visible-content"
  });

  const headingSkip = headings.some((h, idx) => idx > 0 && h.level - headings[idx - 1].level > 1);
  add({
    id: "heading-structure",
    category: "content",
    label: "Heading structure",
    status: headings.length && !headingSkip ? "pass" : headings.length ? "warning" : "fail",
    score: headings.length && !headingSkip ? 5 : headings.length ? 2 : 0,
    maxScore: 5,
    message: `${headings.length} heading(s): H1=${h1s.length}, H2=${h2s.length}, H3=${h3s.length}.`,
    evidence: headings.slice(0, 10).map((h) => `H${h.level}: ${h.text}`).join(" | "),
    recommendation: !headingSkip && headings.length ? null : "Use headings in a logical order, such as H1 then H2 then H3.",
    source: "visible-content"
  });

  add({
    id: "word-count",
    category: "content",
    label: "Visible word count",
    status: wordCount >= 300 ? "pass" : wordCount >= 120 ? "warning" : "fail",
    score: wordCount >= 300 ? 7 : wordCount >= 120 ? 4 : 0,
    maxScore: 7,
    message: `${wordCount} visible words found.`,
    evidence: visibleText.slice(0, 220),
    recommendation: wordCount >= 300 ? null : "Add helpful, original, visible content that answers the page intent.",
    source: "visible-content"
  });

  add({
    id: "readability",
    category: "content",
    label: "Readability scan",
    status: readability.simpleAssessment === "easy_to_scan" ? "pass" : readability.simpleAssessment === "moderate" ? "warning" : "warning",
    score: readability.simpleAssessment === "easy_to_scan" ? 4 : readability.simpleAssessment === "moderate" ? 2 : 1,
    maxScore: 4,
    message: `Average ${readability.avgWordsPerSentence} words per sentence.`,
    evidence: readability.simpleAssessment,
    recommendation: readability.simpleAssessment === "easy_to_scan" ? null : "Use shorter sentences, subheadings, and clearer paragraphs.",
    source: "visible-content"
  });

  add({
    id: "content-ratio",
    category: "content",
    label: "Text-to-HTML ratio",
    status: contentRatio >= 8 ? "pass" : contentRatio >= 4 ? "warning" : "warning",
    score: contentRatio >= 8 ? 3 : contentRatio >= 4 ? 2 : 1,
    maxScore: 3,
    message: `Visible text is ${contentRatio}% of HTML bytes.`,
    evidence: `visibleTextBytes=${Buffer.byteLength(visibleText, "utf8")}, htmlBytes=${htmlBytes}`,
    recommendation: contentRatio >= 8 ? null : "Heavy templates are okay sometimes, but make sure key content is visible in HTML.",
    source: "page-html"
  });

  if (keyword) {
    const placementScore = [keyword.inTitle, keyword.inMeta, keyword.inH1, keyword.bodyOccurrences > 0, keyword.inUrl].filter(Boolean).length;
    add({
      id: "keyword-placement",
      category: "content",
      label: "Target keyword placement",
      status: placementScore >= 3 ? "pass" : placementScore >= 1 ? "warning" : "fail",
      score: placementScore >= 3 ? 7 : placementScore >= 1 ? 3 : 0,
      maxScore: 7,
      message: `Keyword found in ${placementScore}/5 core places.`,
      evidence: JSON.stringify(keyword),
      recommendation: placementScore >= 3 ? null : "Use the target keyword naturally in title, H1, description, URL, and body where relevant.",
      source: "visible-content"
    });
    add({
      id: "keyword-density",
      category: "content",
      label: "Keyword density",
      status: keyword.density > 0 && keyword.density <= 3 ? "pass" : keyword.density > 3 ? "warning" : "warning",
      score: keyword.density > 0 && keyword.density <= 3 ? 3 : keyword.density > 3 ? 1 : 0,
      maxScore: 3,
      message: `Keyword density is ${keyword.density}%.`,
      evidence: `bodyOccurrences=${keyword.bodyOccurrences}, wordCount=${wordCount}`,
      recommendation: keyword.density > 3 ? "Avoid keyword stuffing; write naturally for users." : keyword.density > 0 ? null : "Keyword was not found in body content.",
      source: "visible-content"
    });
  }

  let canonicalAbs = "";
  try { if (canonical) canonicalAbs = new URL(canonical, url).toString(); } catch {}
  add({
    id: "canonical",
    category: "indexing",
    label: "Canonical tag",
    status: canonical ? "pass" : "warning",
    score: canonical ? 5 : 1,
    maxScore: 5,
    message: canonical ? "Canonical tag found." : "Canonical tag is missing.",
    evidence: canonicalAbs || canonical || "No canonical link found.",
    recommendation: canonical ? null : "Add a canonical URL when duplicate or similar URLs may exist.",
    source: "page-html"
  });

  const robotsLower = `${metaRobots} ${input.xRobotsTag || ""}`.toLowerCase();
  const noindex = /noindex/.test(robotsLower);
  const nofollow = /nofollow/.test(robotsLower);
  add({
    id: "robots-indexing",
    category: "indexing",
    label: "Robots indexing directives",
    status: noindex ? "fail" : nofollow ? "warning" : "pass",
    score: noindex ? 0 : nofollow ? 2 : 5,
    maxScore: 5,
    message: noindex ? "Noindex directive detected." : nofollow ? "Nofollow directive detected." : "No blocking robots directive found.",
    evidence: `meta=${metaRobots || "none"}; x-robots-tag=${input.xRobotsTag || "none"}`,
    recommendation: noindex ? "Remove noindex if this page should appear in search." : nofollow ? "Use nofollow only when intentionally blocking link discovery." : null,
    source: "page-html/http-response"
  });

  add({
    id: "viewport",
    category: "technical",
    label: "Mobile viewport",
    status: /width\s*=\s*device-width/i.test(viewport) ? "pass" : viewport ? "warning" : "fail",
    score: /width\s*=\s*device-width/i.test(viewport) ? 5 : viewport ? 2 : 0,
    maxScore: 5,
    message: viewport ? "Viewport tag found." : "Viewport tag is missing.",
    evidence: viewport || "No viewport meta found.",
    recommendation: /width\s*=\s*device-width/i.test(viewport) ? null : "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.",
    source: "page-html"
  });

  add({
    id: "html-lang",
    category: "technical",
    label: "HTML lang attribute",
    status: getHtmlLang(html) ? "pass" : "warning",
    score: getHtmlLang(html) ? 3 : 0,
    maxScore: 3,
    message: getHtmlLang(html) ? `HTML lang is ${getHtmlLang(html)}.` : "HTML lang is missing.",
    evidence: getHtmlLang(html) || "No lang attribute on <html>.",
    recommendation: getHtmlLang(html) ? null : "Add a language attribute, for example <html lang=\"en\">.",
    source: "page-html"
  });

  add({
    id: "charset",
    category: "technical",
    label: "Charset",
    status: charsetMeta ? "pass" : "warning",
    score: charsetMeta ? 3 : 0,
    maxScore: 3,
    message: charsetMeta ? "Charset detected." : "Charset meta is missing.",
    evidence: charsetMeta || "No charset meta found.",
    recommendation: charsetMeta ? null : "Add <meta charset=\"utf-8\"> in the head.",
    source: "page-html"
  });

  add({
    id: "url-slug",
    category: "metadata",
    label: "URL slug readability",
    status: /[A-Z_]|%20/.test(urlObj.pathname) ? "warning" : "pass",
    score: /[A-Z_]|%20/.test(urlObj.pathname) ? 1 : 3,
    maxScore: 3,
    message: "URL path scanned for simple readability.",
    evidence: urlObj.pathname || "/",
    recommendation: /[A-Z_]|%20/.test(urlObj.pathname) ? "Prefer lowercase, hyphen-separated URL slugs." : null,
    source: "final-url"
  });

  add({
    id: "internal-links",
    category: "links",
    label: "Internal links",
    status: internalLinks.length > 0 ? "pass" : "warning",
    score: internalLinks.length > 0 ? 5 : 1,
    maxScore: 5,
    message: `${internalLinks.length} internal link(s) found.`,
    evidence: internalLinks.slice(0, 8).map((a) => `${a.text || "(empty)"} -> ${a.href}`).join(" | "),
    recommendation: internalLinks.length > 0 ? null : "Add relevant internal links to related pages.",
    source: "page-html"
  });

  add({
    id: "anchor-text",
    category: "links",
    label: "Anchor text quality",
    status: emptyAnchors.length === 0 ? "pass" : "warning",
    score: emptyAnchors.length === 0 ? 4 : 1,
    maxScore: 4,
    message: `${emptyAnchors.length} link(s) with empty anchor text.`,
    evidence: emptyAnchors.slice(0, 8).map((a) => a.href).join(" | ") || "All scanned links have text.",
    recommendation: emptyAnchors.length === 0 ? null : "Give links clear descriptive anchor text or aria labels.",
    source: "page-html"
  });

  add({
    id: "external-links-count",
    category: "links",
    label: "External links count only",
    status: "pass",
    score: 1,
    maxScore: 1,
    message: `${externalLinks.length} external link(s) found. This is not a backlink/off-page check.`,
    evidence: externalLinks.slice(0, 8).map((a) => `${a.text || "(empty)"} -> ${a.href}`).join(" | "),
    recommendation: null,
    source: "page-html"
  });

  add({
    id: "blank-external-safety",
    category: "links",
    label: "External _blank link safety",
    status: blankExternalUnsafe.length === 0 ? "pass" : "warning",
    score: blankExternalUnsafe.length === 0 ? 2 : 0,
    maxScore: 2,
    message: `${blankExternalUnsafe.length} unsafe target=_blank external link(s).`,
    evidence: blankExternalUnsafe.slice(0, 8).map((a) => a.href).join(" | ") || "No unsafe external blank links found.",
    recommendation: blankExternalUnsafe.length === 0 ? null : "Add rel=\"noopener noreferrer\" to external links opened in new tabs.",
    source: "page-html"
  });

  add({
    id: "image-alt",
    category: "images",
    label: "Image alt text",
    status: imagesMissingAlt.length === 0 ? "pass" : "warning",
    score: imagesMissingAlt.length === 0 ? 6 : Math.max(0, 6 - imagesMissingAlt.length),
    maxScore: 6,
    message: `${images.length} image(s), ${imagesMissingAlt.length} missing alt attribute(s), ${decorativeImages.length} decorative alt="" image(s).`,
    evidence: imagesMissingAlt.slice(0, 8).map((img) => img.src).join(" | ") || "No missing alt attributes found.",
    recommendation: imagesMissingAlt.length === 0 ? null : "Add meaningful alt text to informative images. Use alt=\"\" only for decorative images.",
    source: "page-html"
  });

  add({
    id: "image-lazy-loading",
    category: "images",
    label: "Image lazy loading",
    status: images.length === 0 || lazyImages.length > 0 ? "pass" : "warning",
    score: images.length === 0 || lazyImages.length > 0 ? 2 : 0,
    maxScore: 2,
    message: `${lazyImages.length}/${images.length} image(s) use loading=lazy.`,
    evidence: images.slice(0, 8).map((img) => `${img.loading || "no-loading"}: ${img.src}`).join(" | "),
    recommendation: images.length === 0 || lazyImages.length > 0 ? null : "Lazy-load non-critical below-the-fold images.",
    source: "page-html"
  });

  add({
    id: "image-dimensions",
    category: "images",
    label: "Image width/height attributes",
    status: imagesMissingSize.length === 0 ? "pass" : "warning",
    score: imagesMissingSize.length === 0 ? 2 : 0,
    maxScore: 2,
    message: `${imagesMissingSize.length}/${images.length} image(s) missing width or height attributes.`,
    evidence: imagesMissingSize.slice(0, 8).map((img) => img.src).join(" | ") || "All scanned images include width and height attributes.",
    recommendation: imagesMissingSize.length === 0 ? null : "Add image width and height to reduce layout shift.",
    source: "page-html"
  });

  add({
    id: "schema",
    category: "structured-data",
    label: "Structured data presence",
    status: schema.jsonLdCount || schema.microdataCount || schema.rdfaCount ? "pass" : "warning",
    score: schema.jsonLdCount || schema.microdataCount || schema.rdfaCount ? 5 : 0,
    maxScore: 5,
    message: `${schema.jsonLdCount} JSON-LD, ${schema.microdataCount} microdata, ${schema.rdfaCount} RDFa item(s).`,
    evidence: schema.types.join(", ") || "No structured data detected.",
    recommendation: schema.jsonLdCount || schema.microdataCount || schema.rdfaCount ? null : "Add relevant structured data only when it matches visible content.",
    source: "page-html"
  });

  const invalidJsonLd = schema.types.includes("invalid-json-ld");
  add({
    id: "jsonld-validity-basic",
    category: "structured-data",
    label: "JSON-LD basic parse",
    status: invalidJsonLd ? "warning" : "pass",
    score: invalidJsonLd ? 0 : 2,
    maxScore: 2,
    message: invalidJsonLd ? "At least one JSON-LD block could not be parsed." : "No invalid JSON-LD found by basic parser.",
    evidence: schema.types.join(", ") || "No JSON-LD issues detected.",
    recommendation: invalidJsonLd ? "Fix malformed JSON-LD syntax." : null,
    source: "page-html"
  });

  add({
    id: "open-graph",
    category: "metadata",
    label: "Open Graph tags",
    status: ogTags.length >= 2 ? "pass" : ogTags.length ? "warning" : "warning",
    score: ogTags.length >= 2 ? 3 : ogTags.length ? 1 : 0,
    maxScore: 3,
    message: `${ogTags.length} Open Graph tag(s) found.`,
    evidence: ogTags.map((m) => `${m.property}=${m.content}`).slice(0, 8).join(" | "),
    recommendation: ogTags.length >= 2 ? null : "Add OG title/description/image for cleaner social sharing.",
    source: "page-html"
  });

  add({
    id: "twitter-card",
    category: "metadata",
    label: "Twitter/X card tags",
    status: twitterTags.length >= 1 ? "pass" : "warning",
    score: twitterTags.length >= 1 ? 2 : 0,
    maxScore: 2,
    message: `${twitterTags.length} Twitter/X card tag(s) found.`,
    evidence: twitterTags.map((m) => `${m.name}=${m.content}`).slice(0, 8).join(" | "),
    recommendation: twitterTags.length >= 1 ? null : "Add Twitter/X card tags if social preview quality matters.",
    source: "page-html"
  });

  add({
    id: "hreflang",
    category: "international",
    label: "Hreflang tags",
    status: hreflangs.length ? "pass" : "info",
    score: hreflangs.length ? 1 : 1,
    maxScore: 1,
    message: `${hreflangs.length} hreflang alternate tag(s) found.`,
    evidence: hreflangs.map((l) => `${l.hreflang} -> ${l.href}`).join(" | "),
    recommendation: hreflangs.length ? null : "Only needed for multilingual or multi-region pages.",
    source: "page-html"
  });

  add({
    id: "render-blocking-js-basic",
    category: "performance-basic",
    label: "Basic JS loading scan",
    status: jsWithoutAsyncDefer.length <= 3 ? "pass" : "warning",
    score: jsWithoutAsyncDefer.length <= 3 ? 3 : 1,
    maxScore: 3,
    message: `${jsWithoutAsyncDefer.length} external script(s) without async/defer.`,
    evidence: jsWithoutAsyncDefer.slice(0, 8).map((s) => s.src).join(" | "),
    recommendation: jsWithoutAsyncDefer.length <= 3 ? null : "Use defer/async for non-critical scripts where safe.",
    source: "page-html"
  });

  add({
    id: "html-size",
    category: "performance-basic",
    label: "HTML size",
    status: htmlBytes <= 500000 ? "pass" : htmlBytes <= 1000000 ? "warning" : "warning",
    score: htmlBytes <= 500000 ? 3 : htmlBytes <= 1000000 ? 1 : 0,
    maxScore: 3,
    message: `HTML response size is ${Math.round(htmlBytes / 1024)}KB.`,
    evidence: `htmlBytes=${htmlBytes}`,
    recommendation: htmlBytes <= 500000 ? null : "Large HTML can slow parsing; remove unused markup where practical.",
    source: "http-response"
  });

  add({
    id: "load-time-basic",
    category: "performance-basic",
    label: "Basic HTML fetch time",
    status: input.loadTimeMs <= 2500 ? "pass" : input.loadTimeMs <= 5000 ? "warning" : "warning",
    score: input.loadTimeMs <= 2500 ? 3 : input.loadTimeMs <= 5000 ? 1 : 0,
    maxScore: 3,
    message: `HTML fetch completed in ${input.loadTimeMs}ms.`,
    evidence: `loadTimeMs=${input.loadTimeMs}`,
    recommendation: input.loadTimeMs <= 2500 ? null : "Improve server response and reduce redirects. This is a basic lab measurement, not field Core Web Vitals.",
    source: "http-response"
  });

  if (input.robotsTxt) {
    add({
      id: "robots-txt",
      category: "indexing",
      label: "robots.txt availability",
      status: input.robotsTxt.status >= 200 && input.robotsTxt.status < 400 ? "pass" : "warning",
      score: input.robotsTxt.status >= 200 && input.robotsTxt.status < 400 ? 2 : 0,
      maxScore: 2,
      message: `robots.txt returned ${input.robotsTxt.status}.`,
      evidence: input.robotsTxt.preview || "No robots.txt preview.",
      recommendation: input.robotsTxt.status >= 200 && input.robotsTxt.status < 400 ? null : "Add robots.txt if you need crawler directives.",
      source: "same-origin-robots.txt"
    });
  }

  if (input.sitemapXml) {
    add({
      id: "sitemap-xml",
      category: "indexing",
      label: "sitemap.xml availability",
      status: input.sitemapXml.status >= 200 && input.sitemapXml.status < 400 ? "pass" : "warning",
      score: input.sitemapXml.status >= 200 && input.sitemapXml.status < 400 ? 2 : 0,
      maxScore: 2,
      message: `sitemap.xml returned ${input.sitemapXml.status}.`,
      evidence: input.sitemapXml.preview || "No sitemap.xml preview.",
      recommendation: input.sitemapXml.status >= 200 && input.sitemapXml.status < 400 ? null : "Add an XML sitemap for larger sites or pages that need discovery help.",
      source: "same-origin-sitemap.xml"
    });
  }

  const purity = getPurityPolicy();
  const rawReport = {
    generatedAt: new Date().toISOString(),
    requestedUrl: input.requestedUrl || input.url,
    finalUrl: url,
    status: input.status,
    contentType: input.contentType || "",
    contentEncoding: input.contentEncoding || "",
    cacheControl: input.cacheControl || "",
    loadTimeMs: input.loadTimeMs,
    htmlBytes,
    redirects: input.redirects || [],
    purity,
    page: {
      title,
      titleLength: title.length,
      metaDescription,
      metaDescriptionLength: metaDescription.length,
      metaRobots,
      xRobotsTag: input.xRobotsTag || "",
      canonical: canonicalAbs || canonical,
      viewport,
      htmlLang: getHtmlLang(html),
      charset: charsetMeta,
      wordCount,
      contentRatio,
      headings: {
        total: headings.length,
        h1: h1s.map((h) => h.text),
        h2Count: h2s.length,
        h3Count: h3s.length,
        outline: headings.slice(0, 30)
      },
      links: {
        total: anchors.length,
        internal: internalLinks.length,
        externalCountOnly: externalLinks.length,
        emptyAnchorText: emptyAnchors.length
      },
      images: {
        total: images.length,
        missingAlt: imagesMissingAlt.length,
        decorativeAltEmpty: decorativeImages.length,
        lazyLoaded: lazyImages.length,
        missingWidthHeight: imagesMissingSize.length
      },
      structuredData: schema,
      social: { openGraphTags: ogTags.length, twitterTags: twitterTags.length },
      hreflangCount: hreflangs.length,
      keyword,
      readability
    },
    checks,
    issues
  };

  return finalizeReport(rawReport);
}

async function safeAuxFetch(url, timeoutMs = 8000) {
  try {
    const result = await safeFetchText(url, { timeoutMs, maxBytes: MAX_AUX_BYTES });
    return {
      url,
      status: result.status,
      ok: result.ok,
      preview: compactWhitespace(result.html.slice(0, 600)),
      bytes: result.bytes
    };
  } catch (error) {
    return { url, status: 0, ok: false, preview: error.message, bytes: 0 };
  }
}

export async function runOnPageAudit({ url, keyword = "", includeSiteFiles = true, timeoutMs = DEFAULT_TIMEOUT_MS, auxTimeoutMs = 8000 } = {}) {
  const normalizedUrl = normalizeInputUrl(url);
  const page = await safeFetchText(normalizedUrl, { maxBytes: MAX_HTML_BYTES, timeoutMs });
  const final = new URL(page.finalUrl);
  let robotsTxt = null;
  let sitemapXml = null;
  if (includeSiteFiles) {
    robotsTxt = await safeAuxFetch(`${final.origin}/robots.txt`, auxTimeoutMs);
    sitemapXml = await safeAuxFetch(`${final.origin}/sitemap.xml`, auxTimeoutMs);
  }
  return analyzePage({
    url: normalizedUrl,
    requestedUrl: normalizedUrl,
    finalUrl: page.finalUrl,
    status: page.status,
    ok: page.ok,
    contentType: page.contentType,
    contentEncoding: page.contentEncoding,
    cacheControl: page.cacheControl,
    xRobotsTag: page.xRobotsTag,
    html: page.html,
    htmlBytes: page.bytes,
    loadTimeMs: page.loadTimeMs,
    redirects: page.redirects,
    keyword,
    robotsTxt,
    sitemapXml
  });
}
