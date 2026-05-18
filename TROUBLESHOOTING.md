# Troubleshooting

## Build failed on Vercel

Open Inspect Deployment > Build Logs and look at the last red error line.

This project is designed to avoid common Vercel build problems:

- no external packages
- no API keys
- no environment variables
- no external URL fetch during build
- build only checks JavaScript syntax and purity scope

Run locally if needed:

```bash
npm install
npm run build
```

## A URL audit fails

Possible pure on-page reasons:

- the website blocks serverless fetch requests
- the page times out
- the hostname cannot resolve
- the page redirects too many times
- the response is too large
- the URL is localhost/private IP, which is blocked for safety
- the response is not available over standard HTTP/HTTPS ports

## Why no backlink result?

This is intentional. Backlink, referring domain, DA, PA, ranking, traffic, search volume, and keyword difficulty are off-page or third-party database metrics. They are excluded to keep the tool pure and page-based.

## Bulk audit timeout safety

The interface lets users paste 10 URLs at once, but it calls the API in small parallel batches. This is safer on Vercel than forcing one serverless request to crawl all 10 URLs before returning.
