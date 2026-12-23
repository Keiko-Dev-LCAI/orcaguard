const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const root = path.join(__dirname, '..');
const wordsPath = path.join(os.tmpdir(), 'app3-guard-row2-words.txt');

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

function fail(msg) {
  console.error(msg);
  process.exitCode = 1;
  throw new Error(msg);
}

(async () => {
  const server = await serve(root);
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'app3-guard-row2-'));
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROME || '/usr/bin/google-chrome',
    headless: true,
    userDataDir: profile,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
  });
  const dumps = [];
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);
    await page.setBypassServiceWorker(true);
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
      req.respond({ status: 200, headers: cors, body: JSON.stringify({ ok: true, tokens: [] }) });
    });

    async function openAt(width, height) {
      await page.setViewport({ width, height });
      await page.goto('http://127.0.0.1:' + port + '/index.html', { waitUntil: 'domcontentloaded', timeout: 30000 });
      await page.waitForFunction('typeof showPage === "function" && typeof sayWhatToType === "function"');
      await page.evaluate(() => {
        window.open = function () { window.__opened = (window.__opened || 0) + 1; return null; };
      });
    }

    async function readPage(id) {
      return page.evaluate((pageId) => {
        const el = document.getElementById(pageId);
        return el ? el.innerText : '';
      }, id);
    }

    async function clickEmpty(buttonId, inputId) {
      const input = await page.$('#' + inputId);
      await input.click({ clickCount: 3 });
      await page.evaluate((id) => { document.getElementById(id).value = ''; }, inputId);
      await page.click('#' + buttonId);
    }

    for (const size of [{ w: 1821, h: 885 }, { w: 390, h: 844 }]) {
      await openAt(size.w, size.h);
      const label = size.w + 'x' + size.h;
      dumps.push('\n===== HOME ' + label + ' =====\n' + await readPage('page-home'));

      await clickEmpty('quickCheckBtn', 'quickCheckInput');
      const quick = await page.$eval('#quickCheckResult', (el) => el.innerText);
      if (!/Paste a token address, a website, or describe the situation/i.test(quick)) fail(label + ' quick check was silent: ' + quick);
      dumps.push('\n===== QUICK ' + label + ' =====\n' + quick);

      await page.evaluate(() => showPage('contract'));
      dumps.push('\n===== CONTRACT ' + label + ' =====\n' + await readPage('page-contract'));
      await clickEmpty('contractBtn', 'contractInput');
      const contract = await page.$eval('#contractResult', (el) => el.innerText);
      if (!/Paste the full contract address/i.test(contract)) fail(label + ' contract empty: ' + contract);
      if (/INVALID ADDRESS/i.test(contract)) fail(label + ' contract used address title');

      await page.evaluate(() => showPage('url'));
      dumps.push('\n===== URL ' + label + ' =====\n' + await readPage('page-url'));
      await clickEmpty('urlBtn', 'urlInput');
      const urlText = await page.$eval('#urlResult', (el) => el.innerText);
      if (!/Paste the full URL/i.test(urlText)) fail(label + ' url empty: ' + urlText);

      await page.evaluate(() => showPage('wallet'));
      dumps.push('\n===== WALLET ' + label + ' =====\n' + await readPage('page-wallet'));
      await clickEmpty('walletBtn', 'walletInput');
      const wallet = await page.$eval('#walletResult', (el) => el.innerText);
      if (!/Paste the address/i.test(wallet)) fail(label + ' verify empty: ' + wallet);
      await page.type('#walletInput', '0x123');
      await page.click('#walletBtn');
      const badWallet = await page.$eval('#walletResult', (el) => el.innerText);
      if (!/wallet address/i.test(badWallet)) fail(label + ' bad wallet: ' + badWallet);
      if (/INVALID ADDRESS/i.test(badWallet)) fail(label + ' wallet title is the shared address badge');

      await clickEmpty('botBtn', 'botInput');
      const bot = await page.$eval('#botResult', (el) => el.innerText);
      if (!/Paste any wallet address/i.test(bot)) fail(label + ' bot empty: ' + bot);

      await page.evaluate(() => showPage('breach'));
      dumps.push('\n===== BREACH ' + label + ' =====\n' + await readPage('page-breach'));
      await clickEmpty('breachBtn', 'breachInput');
      const emptyMail = await page.$eval('#breachResult', (el) => el.innerText);
      if (/INVALID ADDRESS/i.test(emptyMail)) fail(label + ' empty email title: ' + emptyMail);
      if (!/email/i.test(emptyMail)) fail(label + ' empty email: ' + emptyMail);
      await page.type('#breachInput', 'not-an-email');
      await page.click('#breachBtn');
      const badMail = await page.$eval('#breachResult', (el) => el.innerText);
      if (/INVALID ADDRESS/i.test(badMail)) fail(label + ' bad email title: ' + badMail);
      if (!/email/i.test(badMail)) fail(label + ' bad email: ' + badMail);
      const opened = await page.evaluate(() => window.__opened || 0);
      if (opened) fail(label + ' breach opened a tab');

      await page.evaluate(() => showPage('buylcai'));
      const ways = await page.$eval('#buylcaiWaysBody', (el) => el.innerText);
      dumps.push('\n===== BUY ' + label + ' =====\n' + await readPage('page-buylcai'));
      if (!/1\. Official bridge/.test(ways) || !/2\. Uniswap/.test(ways) || !/3\. Official bridge/.test(ways) || !/4\. Centralized/.test(ways)) {
        fail(label + ' ways numbers: ' + ways.slice(0, 400));
      }
      if (/5\. Centralized/.test(ways)) fail(label + ' ways still skip to 5');
      const bridge = await page.$eval('#buylcaiBridgeBody', (el) => el.innerText);
      if (!/6\. Smart-contract wallet/.test(bridge)) fail(label + ' bridge steps were renumbered');

      await page.evaluate(() => showPage('ask'));
      dumps.push('\n===== ASK ' + label + ' =====\n' + await readPage('page-ask'));
      const ask = await page.$eval('#askSub', (el) => el.innerText);
      if (/AIVM|participate/i.test(ask)) fail(label + ' ask sentence: ' + ask);
      if (!/plain words/i.test(ask)) fail(label + ' ask rewrite missing: ' + ask);
      const before = await page.$$eval('#aiMessages .ai-msg', (els) => els.length);
      await page.click('#aiSend');
      const after = await page.$$eval('#aiMessages .ai-msg', (els) => els.length);
      const sent = await page.$eval('#aiMessages', (el) => el.innerText);
      if (after <= before || !/Describe what you're unsure about/i.test(sent)) fail(label + ' send empty: ' + sent);

      const home = await page.evaluate(() => {
        showPage('home');
        const n = document.querySelectorAll('#page-home .section-card').length;
        return { n, intro: document.getElementById('homeIntro').innerText };
      });
      if (!home.intro.includes(String(home.n)) || /eight/i.test(home.intro)) fail(label + ' home count ' + home.n + ' ' + home.intro);

      await page.evaluate(() => showPage('audit'));
      dumps.push('\n===== AUDIT ' + label + ' =====\n' + await readPage('page-audit'));
      const beforeTip = await page.evaluate(() => {
        const tip = document.getElementById('auditSwitchTip');
        const body = document.getElementById('auditTrustBody').innerText;
        const pageText = document.getElementById('page-audit').innerText;
        return {
          display: getComputedStyle(tip).display,
          bodyHasButton: /button above/i.test(body),
          pageHasTip: /Switch to Ethereum button/i.test(pageText),
        };
      });
      if (beforeTip.display !== 'none' || beforeTip.bodyHasButton || beforeTip.pageHasTip) {
        fail(label + ' tip showed before the button: ' + JSON.stringify(beforeTip));
      }

      await page.evaluate(() => {
        let chain = '0x23f0';
        const addr = '0x1111111111111111111111111111111111111111';
        window.ethereum = {
          request: async ({ method }) => {
            if (method === 'eth_requestAccounts') {
              window.ethereum.selectedAddress = addr;
              return [addr];
            }
            if (method === 'eth_chainId') return chain;
            if (method === 'eth_getBalance' || method === 'eth_call') return '0x0';
            if (method === 'wallet_switchEthereumChain') {
              chain = '0x1';
              return null;
            }
            return null;
          },
        };
      });
      await page.click('#auditConnectBtn');
      await page.waitForFunction(() => {
        const btn = document.getElementById('auditSwitchEth');
        const tip = document.getElementById('auditSwitchTip');
        return btn && btn.offsetParent && getComputedStyle(tip).display !== 'none';
      });
      const shown = await page.$eval('#auditSwitchTip', (el) => el.innerText);
      if (!/Switch to Ethereum button/i.test(shown)) fail(label + ' tip text: ' + shown);
      dumps.push('\n===== AUDIT CONNECTED ' + label + ' =====\n' + await readPage('page-audit'));

      await page.click('#auditSwitchEth');
      await page.waitForFunction(() => getComputedStyle(document.getElementById('auditSwitchTip')).display === 'none'
        && document.getElementById('auditSwitchEth').style.display === 'none');
      const afterSwitch = await page.evaluate(() => document.getElementById('page-audit').innerText);
      if (/Switch to Ethereum button/i.test(afterSwitch)) fail(label + ' tip stayed after switching to Ethereum');

      await page.click('#auditDisconnectBtn');
      await page.waitForFunction(() => getComputedStyle(document.getElementById('auditSwitchTip')).display === 'none');
    }

    fs.writeFileSync(wordsPath, dumps.join('\n'));
    console.log('VISITOR COPY OK');
  } finally {
    await browser.close();
    server.close();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
