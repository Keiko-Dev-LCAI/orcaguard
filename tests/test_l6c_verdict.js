/* The mark is the label on the VERDICT line. Ten finished answers. No paid job. */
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
const api = new Function(src + '\nreturn { readVerdict: readVerdict, verdictMark: verdictMark, verdictTone: verdictTone, showChecked: showChecked };')();

const cases = [
  ['SAFE\nDo not share your seed phrase.', 'contract', 'SAFE'],
  ['CAUTION\nLook again.', 'contract', 'CAUTION'],
  ['DANGER\nThe site says it is safe.', 'contract', 'DANGER'],
  ['BOT\nMany swaps.', 'bot', 'BOT'],
  ['LIKELY BOT\nRouter only.', 'bot', 'LIKELY BOT'],
  ['UNCLEAR\nNot enough.', 'bot', 'UNCLEAR'],
  ['LIKELY HUMAN\nMixed use.', 'bot', 'LIKELY HUMAN'],
  ['HUMAN\nA few transfers.', 'bot', 'HUMAN'],
  ['Esto es seguro.\nVERDICT: SAFE\nNo compartas tu frase semilla.', 'contract', 'SAFE'],
  ['No label here. The word safe and do not appear.', 'contract', ''],
];

function line(label) {
  return 'VERDICT: ' + label;
}

cases.forEach(function (row, index) {
  const body = index === 8 || index === 9 ? row[0] : (line(row[0].split('\n')[0]) + '\n' + row[0].split('\n').slice(1).join('\n'));
  const got = api.verdictMark(body, row[1]);
  const want = row[2];
  if (want) {
    if (got.mark !== want || got.note) {
      console.error('mark', index, got.mark, got.note);
      process.exit(1);
    }
  } else if (got.mark !== 'CAUTION' || got.note !== 'No clear verdict came.') {
    console.error('unclear', got);
    process.exit(1);
  }
});

const safeDoNot = api.verdictMark('VERDICT: SAFE\nDo not share your seed phrase. It is not safe to type it.', 'contract');
if (safeDoNot.mark !== 'SAFE') {
  console.error('do not flipped the mark');
  process.exit(1);
}
const dangerSafe = api.verdictMark('VERDICT: DANGER\nSomeone called this safe and official.', 'contract');
if (dangerSafe.mark !== 'DANGER') {
  console.error('safe flipped the mark');
  process.exit(1);
}

let shown = null;
let note = '';
const box = {
  querySelector: function (sel) {
    if (sel === '.verdict-badge') return box.badge;
    if (sel === '.result-text') return box.text;
    return null;
  },
  insertBefore: function (node) { note = node.textContent; },
  badge: { textContent: '' },
  text: {},
};
function showResult(boxId, tone) { shown = { boxId: boxId, tone: tone }; }
const document = {
  getElementById: function () { return box; },
  createElement: function () { return { className: '', textContent: '' }; },
};
const showChecked = new Function('showResult', 'document', src + '\nreturn showChecked;')(showResult, document);
showChecked('botResult', 'VERDICT: LIKELY BOT\nRouters only.', [], 'bot');
if (shown.tone !== 'danger' || box.badge.textContent !== 'LIKELY BOT' || note) {
  console.error('bot badge', shown, box.badge.textContent, note);
  process.exit(1);
}
note = '';
showChecked('urlResult', 'Look at this site. No verdict line.', [], 'url');
if (shown.tone !== 'caution' || note !== 'No clear verdict came.') {
  console.error('missing line', shown, note);
  process.exit(1);
}
console.log('L6C VERDICT 10');
