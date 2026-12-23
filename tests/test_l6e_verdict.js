/* The whole verdict line is one label. Extra words are not a clear verdict. */
const fs = require('fs');
const path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
const start = html.indexOf('var VERDICT_LABELS');
const end = html.indexOf('function guessVerdict');
if (start < 0 || end < start) {
  console.error('reader missing');
  process.exit(1);
}
const src = html.slice(start, end);
const api = new Function(src + '\nreturn { readVerdict: readVerdict };')();

function mustUnclear(text, kind, name) {
  const got = api.readVerdict(text, kind);
  if (got.clear || got.label) {
    console.error(name);
    process.exit(1);
  }
}

function mustLabel(text, kind, label) {
  const got = api.readVerdict(text, kind);
  if (!got.clear || got.label !== label) {
    console.error(label);
    process.exit(1);
  }
}

mustUnclear('VERDICT: NOT SAFE', 'ask', 'not safe');
mustUnclear('VERDICT: This is not safe', 'contract', 'sentence');
mustUnclear('VERDICT: SAFE? No.', 'url', 'question');
mustUnclear('VERDICT: NOT A BOT', 'bot', 'not a bot');
mustUnclear('VERDICT: SAFE\nVERDICT: DANGER', 'ask', 'two labels');
mustLabel('VERDICT： DANGER', 'ask', 'DANGER');
mustLabel('VERDICT - DANGER', 'contract', 'DANGER');
mustLabel('**VERDICT: CAUTION**', 'airdrop', 'CAUTION');
mustLabel('🛡️ VERDICT: UNCLEAR', 'bot', 'UNCLEAR');

const pollStart = html.indexOf('function pollFailText');
const pollEnd = html.indexOf('// ── Contract checker');
if (pollStart < 0 || pollEnd < pollStart) {
  console.error('poll text missing');
  process.exit(1);
}
const pollSrc = html.slice(pollStart, pollEnd);
const pollFailText = new Function('t', pollSrc + '\nreturn pollFailText;')(function (key) {
  if (key === 'msg_poll_timeout') return 'TIMEOUT_MARK';
  if (key === 'ai_slow') return 'SLOW';
  if (key === 'ai_unfinished') return 'UNFINISHED';
  return key;
});
if (pollFailText('busy, try again') !== 'busy, try again') {
  console.error('busy words');
  process.exit(1);
}
if (pollFailText('TIMEOUT_MARK') !== 'SLOW' || pollFailText('other') !== 'UNFINISHED') {
  console.error('poll text');
  process.exit(1);
}
console.log('L6E VERDICT 11');
