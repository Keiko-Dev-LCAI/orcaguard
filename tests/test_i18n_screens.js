const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const root = path.join(__dirname, '..');
const wordsPath = path.join(os.tmpdir(), 'app3-guard-row3-words.txt');

function serve(dir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      if (urlPath === '/') urlPath = '/index.html';
      const file = path.normalize(path.join(dir, urlPath));
      if (!file.startsWith(dir)) { res.writeHead(403); res.end(); return; }
      fs.readFile(file, (err, data) => {
        if (err) { res.writeHead(404); res.end(); return; }
        const type = file.endsWith('.js') ? 'text/javascript' : 'text/html';
        res.writeHead(200, { 'Content-Type': type });
        res.end(data);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function fail(msg) { throw new Error(msg); }

(async () => {
  const server = await serve(root);
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'app3-guard-row3-'));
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
      if (!url.startsWith('http://localhost:8186/')) { req.continue(); return; }
      const headers = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      };
      if (req.method() === 'OPTIONS') { req.respond({ status: 204, headers }); return; }
      req.respond({ status: 200, headers: { ...headers, 'Content-Type': 'application/json' }, body: '{"ok":true}' });
    });

    async function openAt(w, h) {
      await page.setViewport({ width: w, height: h });
      await page.goto('http://127.0.0.1:' + port + '/index.html', { waitUntil: 'domcontentloaded' });
      await page.waitForFunction('typeof applyI18n === "function"');
    }
    async function pick(label) {
      await page.evaluate((name) => {
        const btn = [...document.querySelectorAll('.lang-btn')].find((b) => b.textContent.includes(name));
        if (!btn) throw new Error('no lang ' + name);
        btn.click();
      }, label);
    }
    async function read(id) {
      return page.evaluate((pageId) => document.getElementById(pageId).innerText, id);
    }

    async function homeBox() {
      await page.evaluate(() => showPage('home'));
      return page.evaluate(() => document.querySelector('#page-home .check-box').innerText);
    }
    async function tipBits() {
      await page.evaluate(() => showPage('tips'));
      const opened = await page.evaluate(() => {
        const summary = document.getElementById('tipsGlossarySummary');
        const steps = document.getElementById('tipsStepsSummary');
        if (!summary || !steps) return false;
        const gloss = summary.parentElement;
        const stepBox = steps.parentElement;
        gloss.open = false;
        stepBox.open = false;
        summary.click();
        steps.click();
        return !!(gloss.open && stepBox.open);
      });
      if (!opened) fail('glossary or steps did not open');
      return page.evaluate(() => [
        document.getElementById('tipsGasContent').innerText,
        document.getElementById('tipsGlossarySummary').innerText,
        document.getElementById('tipsGlossaryBody').innerText,
        document.getElementById('tipsStepsSummary').innerText,
        document.getElementById('tipsStepsBody').innerText,
      ].join('\n'));
    }

    const langs = [
      ['Spanish', /gasolina|combustible|Plain-English|in English/i, /Glosario en palabras sencillas/],
      ['French', /essence|Plain-English|en anglais/i, /Glossaire en mots simples/],
      ['Portuguese', /gasolina|em inglês|Plain-English/i, /Glossário em palavras simples/],
      ['German', /Benzin|Strom kommt|Plain-English|auf Englisch/i, /Glossar in einfachen Worten/],
      ['Japanese', /Plain-English|Your crypto safety companion|&rar;|Quick check/i, /かんたん確認/],
      ['Chinese', /Plain-English|in English/i, /通俗词汇/],
    ];

    for (const size of [{ w: 1821, h: 885 }, { w: 390, h: 844 }]) {
      const label = size.w + 'x' + size.h;
      await openAt(size.w, size.h);
      await pick('Spanish');
      await page.evaluate(() => showPage('audit'));
      const audit = await read('page-audit');
      dumps.push('\n===== ES AUDIT ' + label + ' =====\n' + audit);
      if (!/se envía al servidor/.test(audit) || /No se almacena/.test(audit)) fail(label + ' spanish privacy');
      await page.evaluate(() => showPage('tips'));
      const tips = await read('page-tips');
      dumps.push('\n===== ES TIPS ' + label + ' =====\n' + tips);
      if (/gasolina|combustible/i.test(tips)) fail(label + ' spanish petrol word');

      await pick('Japanese');
      await page.evaluate(() => showPage('home'));
      const home = await read('page-home');
      dumps.push('\n===== JA HOME ' + label + ' =====\n' + home);
      if (/Your crypto safety companion|&rar;/.test(home)) fail(label + ' japanese welcome');
      if (!/安全ガイド/.test(home)) fail(label + ' japanese home missing');
      if (!/かんたん確認/.test(home)) fail(label + ' japanese quick check still English');

      await pick('Portuguese');
      await page.evaluate(() => showPage('ask'));
      const ask = await read('page-ask');
      dumps.push('\n===== PT ASK ' + label + ' =====\n' + ask);
      if (/em inglês|Is this contract address safe|AIVM · Uso gratuito|Gratis/.test(ask)) fail(label + ' portuguese ask');
      if (!/palavras simples/.test(ask)) fail(label + ' portuguese plain words');

      for (const [name, bad, good] of langs) {
        await pick(name);
        const bits = (await homeBox()) + '\n' + (await tipBits());
        dumps.push('\n===== ' + name + ' BITS ' + label + ' =====\n' + bits);
        if (bad.test(bits)) fail(label + ' ' + name + ' still wrong: ' + bits.slice(0, 400));
        if (!good.test(bits)) fail(label + ' ' + name + ' missing translation');
      }
    }
    fs.writeFileSync(wordsPath, dumps.join('\n'));
    console.log('I18N SCREENS OK');
  } finally {
    await browser.close();
    server.close();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
