import { analyzePage, getPurityPolicy } from "../lib/seo-checker.js";

const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Best Renter Emergency Binder Checklist Guide</title>
  <meta name="description" content="A practical renter emergency binder checklist guide with documents, contacts, and safety planning pages for renters.">
  <link rel="canonical" href="https://example.com/renter-emergency-binder">
  <meta property="og:title" content="Renter Emergency Binder">
  <meta property="og:description" content="A calm printable emergency binder guide for renters.">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Article","headline":"Renter Emergency Binder"}</script>
</head>
<body>
  <h1>Renter Emergency Binder Checklist</h1>
  <h2>Documents</h2>
  <p>This renter emergency binder guide helps renters organize lease documents, emergency contacts, insurance details, medical notes, pet details, and evacuation information before a problem happens.</p>
  <p>It keeps simple, calm, printable pages ready for real life situations and makes important contact information easier to find.</p>
  <p>The checklist includes contacts, documents, renter insurance notes, apartment details, utility information, and emergency planning pages.</p>
  <a href="/checklist">Checklist</a>
  <a href="https://example.org/resource" rel="noopener noreferrer" target="_blank">Helpful resource</a>
  <img src="/binder.jpg" alt="Renter emergency binder" width="900" height="600" loading="lazy">
</body>
</html>`;

const report = analyzePage({
  url: "https://example.com/renter-emergency-binder",
  finalUrl: "https://example.com/renter-emergency-binder",
  status: 200,
  ok: true,
  contentType: "text/html; charset=utf-8",
  html,
  htmlBytes: Buffer.byteLength(html, "utf8"),
  loadTimeMs: 120,
  redirects: [],
  keyword: "renter emergency binder",
  robotsTxt: { status: 200, preview: "User-agent: * Allow: /" },
  sitemapXml: { status: 200, preview: "<urlset><url><loc>https://example.com/renter-emergency-binder</loc></url></urlset>" }
});

const required = ["title-exists", "meta-description-exists", "h1-exists", "word-count", "keyword-placement", "image-alt", "schema", "robots-indexing"];
const ids = report.checks.map((check) => check.id);
const missing = required.filter((id) => !ids.includes(id));
if (missing.length) {
  console.error("Smoke test failed. Missing check IDs:", missing.join(", "));
  process.exit(1);
}
const purity = getPurityPolicy();
if (purity.externalApiKeysRequired || purity.thirdPartySeoDatabasesUsed || purity.offPageMetricsUsed || purity.backlinkChecksUsed) {
  console.error("Smoke test failed. Purity flags are wrong.");
  process.exit(1);
}
if (report.score < 70) {
  console.error("Smoke test failed. Unexpectedly low score:", report.score);
  process.exit(1);
}
console.log(`Smoke test passed: score=${report.score}, checks=${report.checks.length}, issues=${report.issues.length}`);
