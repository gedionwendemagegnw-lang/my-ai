#!/usr/bin/env bash
set -euo pipefail

cd /home/claude/a

python3 - <<'EOF'
p = '/mnt/user-data/outputs/index.html'
t = open(p, encoding='utf-8').read()
a = '  document.getElementById("cname").textContent = CHARACTER.name;\n'
assert t.count(a) == 1
t = t.replace(a, a + '  document.getElementById("t").placeholder = "Message " + CHARACTER.name;\n')
open(p, 'w', encoding='utf-8').write(t)

# extract block from "var ARJUN" to "function showPicker" end for a stub run
s = t[t.index('var ARJUN = CHARACTER;'):t.index('var LIVE_RULE =')]
head = t[t.index('var A = {'):t.index('var ARJUN = CHARACTER;')]
open('blk.js', 'w', encoding='utf-8').write(head + s)
EOF

cat > runblk.js <<'EOF'
const fs = require('fs');
const els = {};
function el(id) {
  return els[id] || (els[id] = {
    id,
    src: "arjun.png",
    alt: "",
    style: {},
    textContent: "",
    placeholder: "",
    classList: { add() {}, remove() {} },
    appendChild() {},
    set innerHTML(v) {},
    children: []
  });
}
global.document = {
  getElementById: el,
  querySelector: () => el("hdrimg"),
  documentElement: { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } },
  createElement: () => ({ style: {}, appendChild() {}, classList: {} }),
  title: ""
};
global.setMood = () => {};
global.msgs = [];
global.store = () => {};
global.uk = k => k;
global.showHint = () => {};
global.cloudPush = () => {};
global.confirm = () => true;
global.window = global;

const src = fs.readFileSync('blk.js', 'utf8').replace(/var (A|CHARACTER|ARJUN|VIKTOR|CHARACTERS) =/g, '$1 =');
eval(src + `;global.__t={applyCharacter,CHARACTERS,T,get C(){return CHARACTER}};`);
const t = global.__t;

console.log("start:", t.C.name, t.T());
t.applyCharacter("viktor");
console.log(
  "viktor:",
  t.C.name,
  t.T(),
  t.C.voice,
  t.C.lang,
  document.documentElement.attrs["data-char"],
  el("t").placeholder,
  el("live").style.backgroundImage.slice(0, 22),
  t.C.prompt.includes("'General'")
);
t.applyCharacter("arjun");
console.log(
  "back:",
  t.C.name,
  t.T(),
  t.C.voice,
  document.documentElement.attrs["data-char"],
  el("live").style.backgroundImage === ""
);
t.applyCharacter("nobody");
console.log("fallback:", t.C.name);
EOF

node runblk.js

node -e "
const h = require('fs').readFileSync('/mnt/user-data/outputs/index.html', 'utf8');
const ms = [...h.matchAll(/<script>([\s\S]*?)<\/script>/g)];
ms.forEach((m, i) => {
  try {
    new Function(m[1]);
    console.log('script', i, 'ok');
  } catch (e) {
    console.log('script', i, 'ERR', e.message);
  }
});
"
