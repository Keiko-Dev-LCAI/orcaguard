const fs = require('fs');
const path = require('path');
const text = fs.readFileSync(path.join(__dirname, '..', 'sw.js'), 'utf8');
const names = text.match(/const CACHE = '([^']+)'/g) || [];
if (names.length !== 1) process.exit(1);
if (text.indexOf('fetch(req)') > text.indexOf('caches.match(req)')) process.exit(1);
if (text.indexOf('return cached || fetched') !== -1) process.exit(1);
console.log('SERVICE WORKER OK');
