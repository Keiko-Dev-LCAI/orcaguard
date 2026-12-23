const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const root = path.join(__dirname, '..');
const wordsPath = path.join(os.tmpdir(), 'app3-guard-words.txt');
const FREE = 'OrcaGuard is free. You never pay and never need a wallet to use it.';
const LIMIT = "You've used today's free answers. Please come back tomorrow.";
const BUSY = 'The checker is busy. Try again in a few minutes.';
const DOWN = 'The checker could not be reached. Try again in a few minutes.';
const STORE = 'The checker cannot take a question right now. Try again in a few minutes.';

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
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--disable-features=ServiceWorker'],
  });
  const posts = [];
  const walletCalls = [];
  let mode = 'ok';
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);
    await page.evaluateOnNewDocument(() => {
      window.ethereum = {
        request: async function (call) {
          window.__walletCalls = window.__walletCalls || [];
          window.__walletCalls.push(call && call.method);
          throw new Error('wallet should not be asked');
        },
      };
    });
    await page.setRequestInterception(true);
    page.on('request', (req) => {
      const url = req.url();
      let host = '';
      try { host = new URL(url).hostname; } catch (e) { host = ''; }
      if (host !== '127.0.0.1' && host !== 'localhost') {
        req.abort();
        return;
      }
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
      posts.push({
        url: url,
        signature: body.signature || '',
        wallet: body.wallet || '',
        auth: body.auth_message || '',
      });
      if (mode === 'down') {
        req.respond({ status: 500, headers: cors, body: JSON.stringify({ error: 'no' }) });
        return;
      }
      if (mode === 'busy') {
        req.respond({ status: 503, headers: cors, body: JSON.stringify({ error: 'busy, try again' }) });
        return;
      }
      if (mode === 'store') {
        req.respond({ status: 503, headers: cors, body: JSON.stringify({ ok: false, error: STORE }) });
        return;
      }
      if (mode === 'limit') {
        req.respond({
          status: 429,
          headers: cors,
          body: JSON.stringify({ ok: false, limitReached: true, error: LIMIT }),
        });
        return;
      }
      if (mode === 'denied') {
        req.respond({ status: 401, headers: cors, body: JSON.stringify({ ok: false, error: 'The check did not run.' }) });
        return;
      }
      if (url.includes('/api/check-wallet')) {
        req.respond({
          status: 200,
          headers: cors,
          body: JSON.stringify({ ok: true, verdict: 'caution', note: 'Checked from the address you typed.' }),
        });
        return;
      }
      req.respond({
        status: 200,
        headers: cors,
        body: JSON.stringify({ ok: true, quick: true, verdict: 'safe', name: 'Example', note: 'This check ran.' }),
      });
    });

    async function openAt(width, height) {
      await page.setViewport({ width: width, height: height });
      await page.goto('http://127.0.0.1:' + port + '/index.html', { waitUntil: 'domcontentloaded', timeout: 30000 });
      await page.waitForFunction('typeof showPage === "function" && typeof checkContract === "function" && typeof applyI18n === "function"');
    }

    function noVerdict(cls, where) {
      if (/result-(safe|caution|danger)/.test(cls)) throw new Error(where + ' used a verdict ' + cls);
    }

    const dumps = [];
    for (const size of [{ w: 1821, h: 885 }, { w: 390, h: 844 }]) {
      await openAt(size.w, size.h);
      const text = await page.evaluate(() => {
        const pages = ['contract', 'url', 'wallet', 'ask', 'tips', 'buylcai'];
        const parts = pages.map((id) => {
          showPage(id);
          const el = document.getElementById('page-' + id);
          return 'PAGE ' + id + '\n' + (el ? el.innerText : '');
        });
        document.getElementById('footerTerms').click();
        const terms = document.getElementById('orca-terms-overlay');
        parts.push('PAGE terms\n' + (terms ? terms.innerText : ''));
        document.getElementById('orca-terms-overlay').style.display = 'none';
        return parts.join('\n----\n');
      });
      dumps.push('SIZE ' + size.w + 'x' + size.h + '\n' + text);
      const notes = await page.evaluate(() => {
        showPage('contract');
        return Array.from(document.querySelectorAll('[data-ai-note]')).map((el) => el.textContent);
      });
      if (!notes.length || notes.some((note) => note !== FREE)) throw new Error('note at ' + size.w);
      const lines = await page.evaluate(() => ({
        tips: document.getElementById('freeLineTips').textContent,
        terms: document.getElementById('freeLineTerms').textContent,
        get: document.body.innerText.includes('Get LCAI'),
        pay: document.documentElement.innerHTML.includes('keiko-pay') || document.documentElement.innerHTML.includes('getlcai'),
      }));
      if (lines.tips !== FREE || lines.terms !== FREE) throw new Error('free line at ' + size.w);
      if (lines.get || lines.pay) throw new Error('pay offer still on the page');
      const named = await page.evaluate(() => document.body.textContent.includes('AIVM'));
      if (named) throw new Error('program name on screen at ' + size.w);
    }
    fs.writeFileSync(wordsPath, dumps.join('\n\n========\n\n'));

    await openAt(390, 844);
    const phone = await page.evaluate(() => {
      const name = document.querySelector('.mobile-app-name');
      const row = document.querySelector('.mobile-brand-row');
      const grid = document.getElementById('mobileLangGrid');
      const more = document.getElementById('mobileMore');
      const nameBox = name.getBoundingClientRect();
      const moreBox = more.getBoundingClientRect();
      return {
        name: name.textContent,
        nameFirst: row.firstElementChild === name,
        nameSeen: nameBox.width > 0 && nameBox.top >= 0,
        hidden: grid.hasAttribute('hidden'),
        moreText: more.textContent,
        moreSeen: moreBox.width > 0 && moreBox.right <= window.innerWidth + 1 && moreBox.bottom <= window.innerHeight + 1,
      };
    });
    if (phone.name !== 'OrcaGuard' || !phone.nameFirst || !phone.nameSeen) throw new Error('phone name');
    if (!phone.hidden) throw new Error('languages were open on arrival');
    if (phone.moreText !== 'More' || !phone.moreSeen) throw new Error('More is not on the phone');
    await page.click('#mobileLangBtn');
    const langs = await page.evaluate(() => {
      const grid = document.getElementById('mobileLangGrid');
      const buttons = Array.from(grid.querySelectorAll('button')).map((b) => b.textContent);
      return { hidden: grid.hasAttribute('hidden'), buttons: buttons };
    });
    if (langs.hidden || langs.buttons.length !== 7) throw new Error('language list ' + langs.buttons.length);
    await page.evaluate(() => {
      const button = Array.from(document.querySelectorAll('#mobileLangGrid button')).find((b) => b.dataset.id === 'es');
      button.click();
    });
    const spanish = await page.evaluate(() => document.querySelector('#page-contract [data-ai-note]').textContent);
    if (!spanish.startsWith('OrcaGuard es gratis.')) throw new Error('spanish note');
    await page.evaluate(() => {
      const button = Array.from(document.querySelectorAll('#mobileLangGrid button')).find((b) => b.dataset.id === 'en');
      button.click();
    });
    await page.click('#mobileMore');
    const opened = await page.evaluate(() => {
      const panel = document.getElementById('mobileMorePanel');
      return { open: panel.classList.contains('open'), text: panel.innerText };
    });
    if (!opened.open || !opened.text.includes('Check a Contract') || !opened.text.includes('Ask OrcaGuard')) {
      throw new Error('More panel');
    }
    await page.evaluate(() => document.querySelector('#mobileMorePanel button').click());
    const closed = await page.evaluate(() => ({
      open: document.getElementById('mobileMorePanel').classList.contains('open'),
      home: document.getElementById('page-home').classList.contains('active'),
    }));
    if (opened.text && closed.open) throw new Error('More stayed open');
    if (!closed.home) throw new Error('More did not open Home');

    await openAt(1821, 885);
    const buttons = [
      ['contract', 'contractInput', 'contractBtn', 'contractResult'],
      ['url', 'urlInput', 'urlBtn', 'urlResult'],
      ['wallet', 'walletInput', 'walletBtn', 'walletResult'],
      ['wallet', 'botInput', 'botBtn', 'botResult'],
      ['ask', 'aiInput', 'aiSend', 'aiMessages'],
    ];
    for (const row of buttons) {
      const got = await page.evaluate(async (pageName, inputId, btnId, boxId) => {
        showPage(pageName);
        const input = document.getElementById(inputId);
        input.value = '';
        const hint = fieldHint(input);
        document.getElementById(btnId).click();
        await new Promise((resolve) => setTimeout(resolve, 50));
        const box = document.getElementById(boxId);
        return { hint: hint, text: box.innerText, cls: box.className };
      }, row[0], row[1], row[2], row[3]);
      if (!got.hint || !got.text.includes(got.hint)) throw new Error('empty ' + row[1] + ' said ' + got.text);
      noVerdict(got.cls, 'empty ' + row[1]);
    }

    const sample = await page.evaluate(() => '0x' + 'ab'.repeat(20));
    posts.length = 0;
    mode = 'ok';
    const beforeSafe = await page.evaluate(() => document.getElementById('contractResult').className);
    noVerdict(beforeSafe, 'before a check');
    await page.evaluate((value) => {
      showPage('contract');
      document.getElementById('contractInput').value = value;
    }, sample);
    await page.click('#contractBtn');
    await page.waitForFunction(() => document.getElementById('contractResult').className.includes('result-safe'));
    const ran = await page.evaluate(() => document.getElementById('contractResult').innerText);
    if (!ran.includes('This check ran.')) throw new Error('check text');
    const calls = await page.evaluate(() => window.__walletCalls || []);
    walletCalls.push.apply(walletCalls, calls);
    if (walletCalls.length) throw new Error('wallet was asked');
    const sent = posts.filter((p) => p.url.includes('check-contract'));
    if (sent.length !== 1 || sent[0].signature || sent[0].wallet || sent[0].auth) throw new Error('check was signed');

    mode = 'busy';
    await page.evaluate(() => {
      showPage('url');
      document.getElementById('urlInput').value = 'https://plain-example.test';
    });
    await page.click('#urlBtn');
    await page.waitForFunction((text) => document.getElementById('urlResult').textContent.includes(text), {}, BUSY);
    noVerdict(await page.$eval('#urlResult', (el) => el.className), 'busy');

    mode = 'limit';
    await page.evaluate((value) => {
      showPage('wallet');
      document.getElementById('botInput').value = value;
    }, sample);
    await page.click('#botBtn');
    await page.waitForFunction((text) => document.getElementById('botResult').textContent.includes(text), {}, LIMIT);
    noVerdict(await page.$eval('#botResult', (el) => el.className), 'limit');

    mode = 'store';
    await page.evaluate((value) => {
      showPage('contract');
      document.getElementById('contractInput').value = value;
    }, sample);
    await page.click('#contractBtn');
    await page.waitForFunction((text) => document.getElementById('contractResult').textContent.includes(text), {}, STORE);
    const storeText = await page.$eval('#contractResult', (el) => el.innerText);
    if (storeText.includes(BUSY)) throw new Error('store looked busy');
    noVerdict(await page.$eval('#contractResult', (el) => el.className), 'store');

    mode = 'down';
    await page.evaluate(() => {
      showPage('ask');
      document.getElementById('aiInput').value = 'Is this a trick?';
    });
    await page.click('#aiSend');
    await page.waitForFunction((text) => document.getElementById('aiMessages').textContent.includes(text), {}, DOWN);
    const askText = await page.evaluate(() => document.getElementById('aiMessages').innerText);
    if (askText.includes('temporarily unavailable') || askText.includes('starting up')) throw new Error('ask blamed a startup');
    if (/\bSAFE\b|\bCAUTION\b|\bDANGER\b/.test(askText)) throw new Error('ask named a verdict');

    mode = 'denied';
    await page.evaluate(() => {
      showPage('url');
      document.getElementById('urlInput').value = 'https://plain-example.test/again';
    });
    await page.click('#urlBtn');
    await page.waitForFunction(() => document.getElementById('urlResult').textContent.includes('The check did not run.'));
    const denied = await page.evaluate(() => ({
      cls: document.getElementById('urlResult').className,
      text: document.getElementById('urlResult').innerText,
      connect: !!document.querySelector('#urlResult .check-btn'),
    }));
    noVerdict(denied.cls, 'denied');
    if (denied.connect || denied.text.includes('signature') || /\bSAFE\b|\bCAUTION\b|\bDANGER\b/.test(denied.text)) {
      throw new Error('denied looked like a verdict');
    }

    posts.length = 0;
    mode = 'ok';
    await page.evaluate((value) => {
      showPage('wallet');
      document.getElementById('walletInput').value = value;
    }, sample);
    await page.click('#walletBtn');
    await page.waitForFunction(() => document.getElementById('walletResult').textContent.includes('Checked from the address you typed.'));
    const typedCalls = await page.evaluate(() => window.__walletCalls || []);
    if (typedCalls.length) throw new Error('typed address asked the wallet');
    if (!posts.some((p) => p.url.includes('check-wallet') && !p.signature)) throw new Error('typed address was not checked');

    const bridge = await page.evaluate(() => {
      showPage('buylcai');
      return document.getElementById('page-buylcai').innerText;
    });
    if (!bridge.includes('Buy') || !bridge.includes('bridge.lightchain.ai')) throw new Error('bridge lesson missing');

    console.log('FREE SCREENS OK');
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
