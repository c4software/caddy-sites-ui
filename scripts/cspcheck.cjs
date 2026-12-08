// node cspcheck.cjs <static dir>: Alpine expressions the CSP build cannot parse,
// or that read globals (not reachable in the CSP build)
const fs = require('fs'), path = require('path');
const { Tokenizer, Parser } = require('./cspparse.js');
const GLOBALS = /\b(Math|JSON|Object|Number|String|Date|Array|parseInt|parseFloat|window|document|location|console|encodeURIComponent|decodeURIComponent|navigator|localStorage|Intl|setTimeout|Promise|Boolean|Infinity|NaN|isNaN|RegExp|Set|Map|history)\b/;
const files = [];
(function walk(d) { for (const f of fs.readdirSync(d)) { const p = path.join(d, f); if (fs.statSync(p).isDirectory()) { if (f !== 'vendor') walk(p); } else if (p.endsWith('.html')) files.push(p); } })(process.argv[2]);
const attr = /\s((?:x-[\w:.-]+|@[\w.:-]+|:[\w.-]+))="([^"]*)"/g;
let n = 0, bad = 0;
for (const f of files) {
  const t = fs.readFileSync(f, 'utf8');
  for (const m of t.matchAll(attr)) {
    const [, name, raw] = m;
    if (/^x-(include|route|template|transition|cloak|ref|id)\b/.test(name) && !name.startsWith('x-if')) continue;
    const src = name === 'x-for' ? raw.replace(/^.*?\s(in|of)\s/, '') : raw;
    const e = src.replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
    if (!e.trim()) continue;
    n++;
    let why = '';
    try { new Parser(new Tokenizer(e).tokenize()).parse(); } catch (err) { why = err.message; }
    const strip = e.replace(/'[^']*'|"[^"]*"/g, "''");
    if (!why && GLOBALS.test(strip)) why = 'global ' + strip.match(GLOBALS)[0];
    if (why) { bad++; const line = t.slice(0, m.index).split('\n').length; console.log(`${path.relative(process.argv[2], f)}:${line} ${name}="${e.slice(0, 110)}"  -- ${why}`); }
  }
}
console.log(`${bad} / ${n}`);
