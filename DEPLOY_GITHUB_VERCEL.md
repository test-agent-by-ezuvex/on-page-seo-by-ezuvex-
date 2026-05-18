# Deploy from GitHub to Vercel

## Upload to GitHub

Upload these files and folders:

```text
api/
lib/
public/
scripts/
.github/
package.json
package-lock.json
vercel.json
README.md
DEPLOY_GITHUB_VERCEL.md
TROUBLESHOOTING.md
.gitignore
```

Do not upload:

```text
node_modules/
.vercel/
.env
```

## Vercel settings

```text
Framework Preset: Other
Root Directory: ./
Install Command: npm install
Build Command: npm run build
Output Directory: leave empty
Environment Variables: none
```

## After deploy

Open:

```text
https://your-project.vercel.app
```

Health endpoint:

```text
https://your-project.vercel.app/api/health
```

## Bulk usage

The UI accepts up to 10 URLs, one per line. The browser runs audits up to 3 at a time through the Vercel API to reduce timeout risk. Each URL gets its own result card. Click a card to see details, score reasons, category scores, checks, and purity proof.
