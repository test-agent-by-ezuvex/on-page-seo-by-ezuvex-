import { runOnPageAudit, normalizeInputUrl, assertPureOnPageScope } from "../lib/seo-checker.js";

const MAX_URLS = 10;
const BULK_CONCURRENCY = 3;

function sendJson(res, status, data) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(data, null, 2));
}

async function readBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 128 * 1024) throw new Error("Request body is too large.");
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error("Request body must be valid JSON.");
  }
}

function normalizeUrlList(body) {
  let rawUrls = [];
  if (Array.isArray(body.urls)) rawUrls = body.urls;
  else if (typeof body.urls === "string") rawUrls = body.urls.split(/\r?\n|,/g);
  else if (typeof body.url === "string") rawUrls = [body.url];

  const cleaned = rawUrls
    .map((item) => String(item || "").trim())
    .filter(Boolean);

  if (!cleaned.length) throw new Error("Please provide at least one URL.");
  if (cleaned.length > MAX_URLS) throw new Error(`Maximum ${MAX_URLS} URLs are allowed per run.`);

  return cleaned.map((url) => normalizeInputUrl(url));
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  async function run() {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

async function auditOne(url, index, body) {
  const keywordFromList = Array.isArray(body.keywords) ? body.keywords[index] : "";
  const keyword = String(keywordFromList || body.keyword || "").trim().slice(0, 120);
  const includeSiteFiles = body.includeSiteFiles !== false;

  const purityInput = assertPureOnPageScope(`${url} ${keyword}`);
  if (!purityInput.ok) {
    return {
      ok: false,
      url,
      error: "Off-page/deep SEO terms are not allowed in this pure on-page checker.",
      blockedTerms: purityInput.blockedTerms
    };
  }

  try {
    const report = await runOnPageAudit({
      url,
      keyword,
      includeSiteFiles,
      timeoutMs: body.bulk ? 9000 : 12000,
      auxTimeoutMs: body.bulk ? 4500 : 8000
    });
    return { ok: true, url, report };
  } catch (error) {
    return { ok: false, url, error: error.message || "Audit failed." };
  }
}

function summarizeBulk(results) {
  const successful = results.filter((item) => item.ok && item.report);
  const failed = results.length - successful.length;
  const avgScore = successful.length
    ? Math.round(successful.reduce((sum, item) => sum + item.report.score, 0) / successful.length)
    : 0;
  const best = successful.slice().sort((a, b) => b.report.score - a.report.score)[0] || null;
  const worst = successful.slice().sort((a, b) => a.report.score - b.report.score)[0] || null;
  return {
    total: results.length,
    successful: successful.length,
    failed,
    averageScore: avgScore,
    best: best ? { url: best.report.finalUrl, score: best.report.score, grade: best.report.grade } : null,
    worst: worst ? { url: worst.report.finalUrl, score: worst.report.score, grade: worst.report.grade } : null
  };
}

export default async function handler(req, res) {
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "POST, OPTIONS");
  res.setHeader("access-control-allow-headers", "content-type");

  if (req.method === "OPTIONS") return sendJson(res, 200, { ok: true });
  if (req.method !== "POST") {
    return sendJson(res, 405, {
      ok: false,
      error: "Method not allowed. Use POST.",
      singleExample: { url: "https://example.com", keyword: "optional target keyword" },
      bulkExample: { urls: ["https://example.com", "https://example.org"], keyword: "optional target keyword" }
    });
  }

  try {
    const body = await readBody(req);
    const urls = normalizeUrlList(body);
    const isBulk = urls.length > 1 || Array.isArray(body.urls) || typeof body.urls === "string";
    body.bulk = isBulk;

    if (!isBulk) {
      const result = await auditOne(urls[0], 0, body);
      if (!result.ok) return sendJson(res, 400, result);
      return sendJson(res, 200, { ok: true, report: result.report });
    }

    const results = await mapLimit(urls, BULK_CONCURRENCY, (url, index) => auditOne(url, index, body));
    return sendJson(res, 200, {
      ok: true,
      mode: "bulk",
      maxUrls: MAX_URLS,
      concurrency: BULK_CONCURRENCY,
      summary: summarizeBulk(results),
      results
    });
  } catch (error) {
    return sendJson(res, 400, {
      ok: false,
      error: error.message || "Audit failed."
    });
  }
}
