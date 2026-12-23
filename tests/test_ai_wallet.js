const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const root = path.join(__dirname, '..');
const wordsPath = path.join(os.tmpdir(), 'app3-guard-words.txt');

function serve(dir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      if (urlPath === '/') urlPath = '/index.html';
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
        const type = file.endsWith('.js') ? 'text/javascript'
          : file.endsWith('.html') ? 'text/html'
          : 'application/octet-stream';
        res.writeHead(200, { 'Content-Type': type });
        res.end(data);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Content-Type': 'application/json',
};

(async () => {
  const server = await serve(root);
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'app3-guard-chrome-'));
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROME || '/usr/bin/google-chrome',
    headless: true,
    userDataDir: profile,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
  });
  const posts = [];
  let mode = 'auth';
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);
    await page.setRequestInterception(true);
    page.on('request', (req) => {
      const url = req.url();
      if (!url.startsWith('http://localhost:8186/')) {
        req.continue();
        return;
      }
      if (req.method() === 'OPTIONS') {
        req.respond({ status: 204, headers: cors });
        return;
      }
      if (url.includes('/api/health')) {
        req.respond({ status: 200, headers: cors, body: JSON.stringify({ ok: true }) });
        return;
      }
      let body = {};
      try { body = JSON.parse(req.postData() || '{}'); } catch (e) { body = {}; }
      posts.push({ url: url, signed: !!body.signature, wallet: body.wallet || '' });
      if (mode === 'down') {
        req.respond({ status: 500, headers: cors, body: JSON.stringify({ error: 'no' }) });
        return;
      }
      if (mode === 'busy') {
        req.respond({ status: 503, headers: cors, body: JSON.stringify({ error: 'busy, try again' }) });
        return;
      }
      if (mode === 'limit') {
        req.respond({
          status: 429,
          headers: cors,
          body: JSON.stringify({ ok: false, limitReached: true, error: "You've used all 12 free AI questions for today. Come back tomorrow!" }),
        });
        return;
      }
      if (body.signature) {
        req.respond({
          status: 200,
          headers: cors,
          body: JSON.stringify({ ok: true, quick: true, verdict: 'safe', name: 'Example', note: 'This check ran.' }),
        });
        return;
      }
      req.respond({
        status: 401,
        headers: cors,
        body: JSON.stringify({ ok: false, authRequired: true, error: 'A wallet signature is required.' }),
      });
    });

    async function openAt(width, height) {
      await page.setViewport({ width: width, height: height });
      await page.goto('http://127.0.0.1:' + port + '/index.html', { waitUntil: 'domcontentloaded', timeout: 30000 });
      await page.waitForFunction('typeof showPage === "function" && typeof checkContract === "function"');
    }

    const dumps = [];
    for (const size of [{ w: 1821, h: 885 }, { w: 390, h: 844 }]) {
      await openAt(size.w, size.h);
      const text = await page.evaluate(() => {
        const ids = ['page-contract', 'page-url', 'page-wallet', 'page-ask'];
        return ids.map((id) => {
          showPage(id === 'page-wallet' ? 'wallet' : id.replace('page-', ''));
          const el = document.getElementById(id);
          return 'PAGE ' + id + '\n' + (el ? el.innerText : '');
        }).join('\n----\n');
      });
      dumps.push('SIZE ' + size.w + 'x' + size.h + '\n' + text);
      const note = await page.evaluate(() => {
        showPage('contract');
        const el = document.querySelector('#page-contract [data-ai-note]');
        return el ? el.textContent : '';
      });
      if (!note.includes('A free wallet signature is needed before this check.')) {
        throw new Error('missing beforehand note at ' + size.w);
      }
    }
    fs.writeFileSync(wordsPath, dumps.join('\n\n========\n\n'));

    await openAt(1821, 885);
    await page.evaluate(() => {
      showPage('contract');
      document.getElementById('contractInput').value = '0x1111111111111111111111111111111111111111';
    });
    posts.length = 0;
    mode = 'auth';
    await page.click('#contractBtn');
    await page.waitForFunction(() => {
      const box = document.getElementById('contractResult');
      return box && box.textContent.includes('Not checked yet');
    });
    const falseVerdict = await page.evaluate(() => {
      const box = document.getElementById('contractResult');
      const cls = box.className;
      return {
        cls: cls,
        text: box.innerText,
        caution: cls.includes('result-caution') || cls.includes('result-safe') || cls.includes('result-danger'),
      };
    });
    if (falseVerdict.caution) throw new Error('401 used a verdict class ' + falseVerdict.cls);
    if (!falseVerdict.text.includes('A free wallet signature is needed.')) throw new Error('401 text ' + falseVerdict.text);
    if (!falseVerdict.text.includes('Connect')) throw new Error('401 has no Connect');
    if (falseVerdict.text.includes('SAFE') || falseVerdict.text.includes('CAUTION') || falseVerdict.text.includes('DANGER')) {
      throw new Error('401 box names a verdict');
    }

    await page.evaluate(() => {
      window.ethereum = {
        request: async function (call) {
          if (call.method === 'eth_requestAccounts') {
            window.ethereum.selectedAddress = '0x2222222222222222222222222222222222222222';
            return [window.ethereum.selectedAddress];
          }
          if (call.method === 'personal_sign') {
            window.__signedWith = 'browser';
            return '0x' + 'ab'.repeat(65);
          }
          return null;
        },
      };
    });
    await page.evaluate(() => {
      document.querySelector('#contractResult .check-btn').click();
    });
    await page.waitForFunction(() => document.getElementById('contractResult').className.includes('result-safe'));
    const signed = posts.filter((p) => p.url.includes('check-contract') && p.signed);
    if (!signed.length) throw new Error('Connect did not send the same check with a signature');
    const who = await page.evaluate(() => window.__signedWith);
    if (who !== 'browser') throw new Error('signed with ' + who);

    mode = 'busy';
    await page.evaluate(() => {
      showPage('url');
      document.getElementById('urlInput').value = 'https://wikipedia.org';
    });
    await page.click('#urlBtn');
    await page.waitForFunction(() => document.getElementById('urlResult').textContent.includes('The checker is busy'));
    const busyClass = await page.$eval('#urlResult', (el) => el.className);
    if (/result-(safe|caution|danger)/.test(busyClass)) throw new Error('busy used a verdict');

    mode = 'limit';
    await page.evaluate(() => {
      showPage('wallet');
      document.getElementById('botInput').value = '0x3333333333333333333333333333333333333333';
    });
    await page.click('#botBtn');
    await page.waitForFunction(() => document.getElementById('botResult').textContent.includes("today's free checks") || document.getElementById('botResult').textContent.includes('free AI questions'));
    const limitClass = await page.$eval('#botResult', (el) => el.className);
    if (/result-(safe|caution|danger)/.test(limitClass)) throw new Error('limit used a verdict');

    mode = 'down';
    await page.evaluate(() => {
      showPage('ask');
      document.getElementById('aiInput').value = 'Is this a trick?';
    });
    await page.click('#aiSend');
    await page.waitForFunction(() => {
      const msgs = document.getElementById('aiMessages');
      return msgs.textContent.includes('could not be reached');
    });
    const askFalse = await page.evaluate(() => document.getElementById('aiMessages').textContent);
    if (askFalse.includes('temporarily unavailable') || askFalse.includes('starting up')) {
      throw new Error('ask still blames a startup');
    }
    const powered = await page.$eval('#askPowered', (el) => el.textContent);
    if (powered.includes('Free to use') || powered.includes('AIVM')) throw new Error('ask line ' + powered);

    await page.evaluate(() => { disconnectAudit(); delete window.ethereum; window.__signedWith = ''; });
    mode = 'auth';
    await page.evaluate(() => {
      window.WCEthereumProvider = {
        init: async function () {
          const qr = {
            accounts: ['0x4444444444444444444444444444444444444444'],
            enable: async function () { return this.accounts; },
            request: async function (call) {
              if (call.method === 'eth_requestAccounts') return this.accounts;
              if (call.method === 'personal_sign') {
                window.__signedWith = 'qr';
                return '0x' + 'cd'.repeat(65);
              }
              throw new Error('qr should not be skipped');
            },
          };
          window.ethereum = {
            request: async function () { throw new Error('browser wallet should not sign'); },
          };
          return qr;
        },
      };
      showPage('contract');
      document.getElementById('contractInput').value = '0x5555555555555555555555555555555555555555';
    });
    posts.length = 0;
    await page.click('#contractBtn');
    await page.waitForFunction(() => document.getElementById('contractResult').textContent.includes('Not checked yet'));
    await page.evaluate(() => document.querySelector('#contractResult .check-btn').click());
    await page.waitForFunction(() => document.getElementById('contractResult').className.includes('result-safe'));
    const qrWho = await page.evaluate(() => window.__signedWith);
    if (qrWho !== 'qr') throw new Error('QR wallet was not used, got ' + qrWho);
    if (!posts.some((p) => p.signed)) throw new Error('QR check did not sign');

    console.log('AI WALLET OK');
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
