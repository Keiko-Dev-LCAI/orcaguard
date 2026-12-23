/* Finished answers in every marked form, for each check and each label. No paid job. */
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
const api = new Function(src + '\nreturn { readVerdict: readVerdict, verdictMark: verdictMark, VERDICT_LABELS: VERDICT_LABELS };')();

const forms = [
  function (label) { return '**VERDICT: ' + label + '**\nLook at the note.'; },
  function (label) { return '### VERDICT: ' + label + '\nLook at the note.'; },
  function (label) { return '> VERDICT:\n' + label + '\nLook at the note.'; },
  function (label) { return '- VERDICT:\n' + label + '\nLook at the note.'; },
  function (label) { return 'VERDICT:\n**' + label + '**\nLook at the note.'; },
];

let count = 0;
Object.keys(api.VERDICT_LABELS).forEach(function (kind) {
  const labels = api.VERDICT_LABELS[kind];
  labels.forEach(function (label) {
    forms.forEach(function (form, formAt) {
      const got = api.verdictMark(form(label), kind);
      if (got.mark !== label || got.note) {
        console.error('form', kind, label, formAt, got);
        process.exit(1);
      }
      count += 1;
    });
  });
  const many = api.verdictMark('VERDICT: ' + labels.join(' / ') + '\nnote', kind);
  if (many.mark !== 'CAUTION' || many.note !== 'No clear verdict came.') {
    console.error('many', kind, many);
    process.exit(1);
  }
  count += 1;
});

const oldTemplate = api.verdictMark('1. VERDICT: SAFE / CAUTION / DANGER\nThen some advice.', 'contract');
if (oldTemplate.mark !== 'CAUTION' || oldTemplate.note !== 'No clear verdict came.') {
  console.error('old template', oldTemplate);
  process.exit(1);
}

const boldDanger = api.verdictMark('**VERDICT: DANGER**\nDo not share your seed phrase.', 'ask');
if (boldDanger.mark !== 'DANGER' || boldDanger.note) {
  console.error('bold danger', boldDanger);
  process.exit(1);
}

console.log('L6D VERDICT ' + count);
