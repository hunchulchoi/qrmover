// Inlines /*@inline path*/ markers so each page is one self-contained HTML file
// (works from file:// with no fetch, no modules, no external scripts).
const fs = require('fs');
const path = require('path');

const root = __dirname;
fs.mkdirSync(path.join(root, 'dist'), { recursive: true });

for (const page of ['sender.html', 'receiver.html']) {
  const src = fs.readFileSync(path.join(root, 'src', page), 'utf8');
  const out = src.replace(/\/\*@inline (\S+)\*\//g, (_, p) =>
    fs.readFileSync(path.join(root, p), 'utf8').replace(/<\/script/gi, '<\\/script'));
  fs.writeFileSync(path.join(root, 'dist', page), out);
  console.log(`dist/${page}  ${(out.length / 1024).toFixed(0)} KB`);
}
