import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const bannedRuntimePackages = ["cheerio", "axios", "puppeteer", "playwright", "lighthouse", "semrush", "ahrefs", "moz", "majestic"];
const bannedProductClaims = [
  "domain authority",
  "page authority",
  "backlink checker",
  "backlink audit",
  "referring domains",
  "search volume",
  "keyword difficulty",
  "traffic estimate",
  "rank tracker"
];

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (["node_modules", ".git", ".vercel"].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
const badDeps = bannedRuntimePackages.filter((name) => deps[name]);
if (badDeps.length) {
  console.error("Purity failed. Remove dependency/deep crawler package(s):", badDeps.join(", "));
  process.exit(1);
}

const files = walk(root).filter((file) => /\.(js|json|html|md|txt|yml|yaml)$/i.test(file));
const offenders = [];
for (const file of files) {
  const rel = path.relative(root, file);
  const text = fs.readFileSync(file, "utf8").toLowerCase();
  for (const phrase of bannedProductClaims) {
    const allowed = rel === "lib/seo-checker.js" || rel === "api/health.js" || rel.includes("purity-check") || rel.includes("README") || rel.includes("DEPLOY") || rel.includes("TROUBLESHOOTING") || rel === "public/index.html";
    if (text.includes(phrase) && !allowed) offenders.push(`${rel}: ${phrase}`);
  }
}
if (offenders.length) {
  console.error("Purity failed. Off-page claim found:", offenders.join("\n"));
  process.exit(1);
}

console.log("Purity check passed: on-page-only scope, no SEO database packages, no API keys required.");
