# Verify the live site

You do not have to trust that https://quantaquill.com runs this code. Check it.

## 1. In the browser

Open **Proof → This build** on the live site. It downloads `build.json`, hashes the code your browser is actually running (`app.js`, `worker.js`, `index.html`, `style.css`) with SHA-256, and shows *matches* or *different* for each.

## 2. From source

```bash
git clone https://github.com/quantaquill-app/quantaquill
cd quantaquill
npm ci --onnxruntime-node-install-cuda=skip
npm test
npm run build
cat dist/build.json
```

Compare the hashes with the live manifest:

```bash
curl -s https://quantaquill.com/build.json
```

They should match file for file.

## 3. In GitHub Actions

Every deploy runs in the open: **Actions → pages**. The log prints `dist/build.json` right before the files are published, so you can match the hashes against a specific commit.

## 4. Network silence

Open the browser's developer tools, **Network** tab, then use Private AI or the Journal after the model has loaded. No requests carry your notes, prompts or answers.
