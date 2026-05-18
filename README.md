# Pure On-Page SEO Checker - Bulk Vercel Version

A zero-dependency, API-free, GitHub-to-Vercel-ready on-page SEO checker.

This project checks only data that can be verified from the target page itself:

- target page HTTP response
- final HTML
- visible content extracted from HTML
- same-origin robots.txt
- same-origin sitemap.xml

It intentionally does not check backlinks, referring domains, domain authority, page authority, traffic estimates, keyword search volume, keyword difficulty, rankings, or competitor off-page data.

## Features

- Bulk audit: up to 10 URLs at once
- Click any completed URL to view full detail
- Per-URL SEO score and grade
- Score breakdown by category
- Lost-points explanation for every deduction
- Evidence and source for each issue
- JSON copy/download for all results or a selected URL
- Vercel serverless API
- No API keys
- No environment variables
- No dependencies

## Checks included

- HTTP status
- HTTPS
- Redirect chain
- Title exists and title length
- Meta description exists and length
- H1 existence and count
- Heading outline
- Visible word count
- Readability scan
- Text-to-HTML ratio
- Target keyword placement and density, optional
- Canonical tag
- Meta robots and X-Robots-Tag
- Mobile viewport
- HTML lang
- Charset
- URL slug readability
- Internal links
- External links count only
- Empty anchor text
- External target blank safety
- Image alt text
- Image lazy loading
- Image width and height attributes
- JSON-LD, microdata, RDFa presence
- Basic JSON-LD parse check
- Open Graph tags
- Twitter/X card tags
- Hreflang tags
- Basic JavaScript loading scan
- HTML size
- Basic HTML fetch time
- robots.txt availability
- sitemap.xml availability

## GitHub to Vercel deployment

1. Create a new GitHub repository.
2. Upload every file/folder in this project.
3. Import that repository into Vercel.
4. Use these settings:

```text
Framework Preset: Other
Root Directory: ./
Install Command: npm install
Build Command: npm run build
Output Directory: leave empty
Environment Variables: none
```

## API examples

Single URL:

```bash
curl -X POST https://your-project.vercel.app/api/check \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com","keyword":"example"}'
```

Bulk URLs, max 10:

```bash
curl -X POST https://your-project.vercel.app/api/check \
  -H "Content-Type: application/json" \
  -d '{"urls":["https://example.com","https://example.org"],"keyword":"example"}'
```

Health check:

```text
https://your-project.vercel.app/api/health
```

## Local optional test

Local testing is optional. Vercel will run the build checks during deployment.

```bash
npm install
npm test
```
