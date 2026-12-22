const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const root = path.join(__dirname, '..');
const EXPECT = '1c6a9f5914c63c5702710a6f933055ea5a80c4bb0a523c31996a03d2fb636aa2';
const umd = fs.readFileSync(path.join(root, 'vendor/walletconnect-ethereum-provider-2.17.3.umd.js'));
const hash = crypto.createHash('sha256').update(umd).digest('hex');
if (hash !== EXPECT) {
  console.error('vendor hash differs from the npm file');
  process.exit(1);
}
const helper = fs.readFileSync(path.join(root, 'vendor/browser-process.js'), 'utf8');
if (!helper.includes('window.process')) {
  console.error('browser helper missing');
  process.exit(1);
}
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
if (!html.includes('browser-process.js') || !html.includes('walletconnect-ethereum-provider-2.17.3.umd.js')) {
  console.error('page is missing the npm scripts');
  process.exit(1);
}
if (html.includes("walletconnect-ethereum-provider-2.17.3.js'")) {
  console.error('page still imports the old build');
  process.exit(1);
}

function serve(dir) {
  return new Promise((resolve) => {
    const harness = '<!DOCTYPE html><meta charset="utf-8"><script src="/vendor/browser-process.js"></script><script src="/vendor/walletconnect-ethereum-provider-2.17.3.umd.js"></script>';
    const server = http.createServer((req, res) => {
      let urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      if (urlPath === '/harness.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(harness);
        return;
      }
      const file = path.normalize(path.join(dir, urlPath));
      if (!file.startsWith(dir)) {
        res.writeHead(403);
        res.end();
        return;
      }
      fs.readFile(file, (err, data) => {
        if (err) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200);
        res.end(data);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

(async () => {
  const server = await serve(root);
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'app3-wc-chrome-'));
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROME || '/usr/bin/google-chrome',
    headless: true,
    userDataDir: profile,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
  });
  try {
    const project = (html.match(/projectId:\s*'([^']+)'/) || [])[1] || '';
    for (const size of [{ w: 1280, h: 800 }, { w: 390, h: 844 }]) {
      const page = await browser.newPage();
      page.setDefaultTimeout(25000);
      await page.setViewport({ width: size.w, height: size.h });
      await page.goto('http://127.0.0.1:' + port + '/harness.html', { waitUntil: 'domcontentloaded', timeout: 30000 });
      await page.waitForFunction("window['@walletconnect/ethereum-provider'] && typeof window['@walletconnect/ethereum-provider'].EthereumProvider.init === 'function'");
      await page.evaluate((projectId) => {
        var Provider = window['@walletconnect/ethereum-provider'].EthereumProvider;
        Provider.init({
          projectId: projectId,
          chains: [1],
          showQrModal: true,
          metadata: { name: 'Stand In', description: 'stand in', url: location.origin, icons: [] }
        }).then(function (provider) { return provider.connect(); }).catch(function () {});
      }, project);
      const seen = await page.waitForFunction(() => {
        const modal = document.querySelector('wcm-modal');
        if (!modal) return '';
        const style = getComputedStyle(modal);
        const host = modal.getBoundingClientRect();
        let wide = host.width;
        let tall = host.height;
        const inner = modal.shadowRoot && modal.shadowRoot.querySelector('div');
        if (inner) {
          const box = inner.getBoundingClientRect();
          wide = Math.max(wide, box.width);
          tall = Math.max(tall, box.height);
        }
        if (style.display !== 'none' && wide > 8 && tall > 8) return 'wc';
        return '';
      }, { timeout: 20000 });
      const kind = await seen.jsonValue();
      if (kind !== 'wc') throw new Error('wallet choice stayed closed at ' + size.w);
      await page.close();
    }
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
  console.log('WALLET CONNECT OK');
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
