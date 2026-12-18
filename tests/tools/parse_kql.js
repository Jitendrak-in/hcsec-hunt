// Syntax-check KQL blocks with Microsoft's Kusto.Language parser (bridge build).
require('@kusto/language-service-next/bridge.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.js');
const fs = require('fs');
const text = fs.readFileSync(process.argv[2], 'utf8');
const blocks = text.split(/\n(?=\/\/ @rule )/).filter(b => /^\/\/ @rule \S+/m.test(b));
let failures = 0;
for (const block of blocks) {
  const id = block.match(/^\/\/ @rule (\S+)/m)[1];
  const query = block.split('\n').filter(l => !l.trim().startsWith('//')).join('\n').trim();
  const code = Kusto.Language.KustoCode.Parse(query);
  const diags = code.GetDiagnostics();
  const n = diags.Count;
  const errs = [];
  for (let i = 0; i < n; i++) {
    const d = diags.getItem(i);
    if (d.Severity === 'Error') errs.push(`${d.Message} @${d.Start}`);
  }
  if (errs.length) { failures++; console.log(`FAIL ${id}: ${errs.join(' | ')}`); }
  else console.log(`ok   ${id}`);
}
console.log(`${blocks.length} blocks, ${failures} with syntax errors`);
process.exit(failures ? 1 : 0);
