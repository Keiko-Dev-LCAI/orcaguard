const fs = require('fs');
const path = require('path');
const vm = require('vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
const start = html.indexOf('function esc(s)');
const end = html.indexOf('function showResult');
if (start < 0 || end < 0) process.exit(1);
const ctx = { URL };
vm.createContext(ctx);
vm.runInContext(html.slice(start, end), ctx);

if (ctx.esc('a<b>&"\'') !== 'a&lt;b&gt;&amp;&quot;&#39;') process.exit(1);
if (ctx.safeHttpUrl('https://etherscan.io/address/abc') !== 'https://etherscan.io/address/abc') process.exit(1);
if (ctx.safeHttpUrl('javascript:alert(1)') !== '') process.exit(1);
if (ctx.safeHttpUrl('https://example.com/"onclick') !== '') process.exit(1);
if (ctx.safeHttpUrl('http://example.com/a?b=1&c=2') !== 'http://example.com/a?b=1&c=2') process.exit(1);
console.log('OUTSIDE TEXT OK');
