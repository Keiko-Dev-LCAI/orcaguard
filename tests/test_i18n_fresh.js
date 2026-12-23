const fs = require('fs');
const path = require('path');
const vm = require('vm');

const src = fs.readFileSync(path.join(__dirname, '..', 'i18n-ui.js'), 'utf8');
const store = { orcaguard_lang: 'en' };
const ctx = {
  window: {},
  localStorage: {
    getItem: (k) => store[k] || null,
    setItem: (k, v) => { store[k] = v; },
  },
};
vm.createContext(ctx);
vm.runInContext(src, ctx);

const I = ctx.window.ORCAGUARD_I18N;
const H = ctx.window.ORCAGUARD_I18N_HASH;
const lines = [];
for (const lang of Object.keys(I)) {
  if (lang === 'en') continue;
  for (const key of Object.keys(I.en)) {
    if (I[lang][key] == null) lines.push(lang + ' missing ' + key);
    else if (!H[lang] || H[lang][key] !== ctx.window.enHash(I.en[key])) lines.push(lang + ' stale ' + key);
  }
}
if (lines.length) {
  console.log(lines.join('\n'));
  process.exit(1);
}

store.orcaguard_lang = 'es';
const staleStamp = H.es.audit_sub;
H.es.audit_sub = 'stale';
const fallback = ctx.window.t('audit_sub');
if (!fallback.startsWith('Connect your wallet')) {
  console.error('stale line did not show English');
  process.exit(1);
}
H.es.audit_sub = staleStamp;
const live = ctx.window.t('audit_sub');
if (!/se envía al servidor/.test(live) || /No se almacena/.test(live)) {
  console.error('spanish audit: ' + live);
  process.exit(1);
}
const gas = ctx.window.t('tips_gas_html');
if (/gasolina|combustible/i.test(gas)) {
  console.error('spanish gas still uses a petrol word');
  process.exit(1);
}
store.orcaguard_lang = 'ja';
const home = ctx.window.t('home_sub');
if (/Your crypto safety companion/.test(home) || /&rar;/.test(ctx.window.t('home_start_html'))) {
  console.error('japanese welcome still mixed');
  process.exit(1);
}
store.orcaguard_lang = 'pt';
if (/em inglês|Is this contract address safe/.test(ctx.window.t('ask_welcome'))) {
  console.error('portuguese welcome still promises English');
  process.exit(1);
}
store.orcaguard_lang = 'fr';
if (/essence/i.test(ctx.window.t('tips_gas_html'))) {
  console.error('french gas still uses a petrol word');
  process.exit(1);
}
store.orcaguard_lang = 'de';
if (/Benzin|Strom kommt/i.test(ctx.window.t('tips_gas_html'))) {
  console.error('german gas still uses a petrol or power word');
  process.exit(1);
}
const englishPromise = /English|anglais|inglés|inglês|Englisch|英語|英文/;
for (const lang of ['es', 'fr', 'pt', 'de', 'ja', 'zh']) {
  store.orcaguard_lang = lang;
  const sample = [
    ctx.window.t('tips_glossary_summary'),
    ctx.window.t('ask_welcome'),
    ctx.window.t('home_intro'),
    ctx.window.t('ask_sub'),
  ].join('\n');
  if (englishPromise.test(sample)) {
    console.error(lang + ' still promises English');
    process.exit(1);
  }
  if (ctx.window.t('quick_label') === ctx.window.ORCAGUARD_I18N.en.quick_label) {
    console.error(lang + ' quick check still English');
    process.exit(1);
  }
}

console.log('I18N CURRENT OK');
