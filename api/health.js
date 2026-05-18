import { getPurityPolicy } from "../lib/seo-checker.js";

export default function handler(req, res) {
  res.statusCode = 200;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify({
    ok: true,
    service: "Pure On-Page SEO Checker",
    version: "4.0.0-bulk",
    deploy: "github-to-vercel-ready",
    maxUrlsPerRun: 10,
    bulkUi: true,
    detailView: true,
    apiKeysRequired: false,
    environmentVariablesRequired: false,
    purity: getPurityPolicy()
  }, null, 2));
}
