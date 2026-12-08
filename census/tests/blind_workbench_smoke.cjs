"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const crypto = require("node:crypto");
const {script,pack} = JSON.parse(fs.readFileSync(0,"utf8"));
const context = {module:{exports:{}}, TextEncoder};
vm.runInNewContext(script, context, {filename:"blind-review-inline.js"});
const core = context.module.exports;
const s = core.createSession(pack);
const labels = ["confirmed_security_risk","hygiene_or_format_only","benign_false_positive","insufficient_evidence"];
function vote(item) {
    const n = item.files.length || item.findings.length;
    const text = item.files[0]?.text || item.findings[0]?.text || "";
    const label = labels[Array.from(text).reduce((sum,ch)=>sum+ch.codePointAt(0),0)%4];
    return {verdict:label,
            risk_categories:label===labels[0] ? ["unsafe_execution"]:[],
            evidence_refs:n ? [0]:[], rationale:"A synthetic review."};
}
assert.throws(()=>core.saveDecision(s,160,vote(pack.packets[160])),/locked/i);
for(let i=0;i<159;i++) core.saveDecision(s,i,vote(pack.packets[i]));
assert.equal(s.primary_sha256,null);
assert.throws(()=>core.exportLines(s),/incomplete/i);
core.saveDecision(s,159,vote(pack.packets[159]));
assert.match(s.primary_sha256,/^[a-f0-9]{64}$/);
assert.equal(s.primary_sha256,crypto.createHash("sha256").update(core.primaryPayload(s)).digest("hex"));
assert.throws(()=>core.saveDecision(s,0,vote(pack.packets[0])),/locked/i);
const restored = core.createSession(pack, core.backup(s));
assert.equal(restored.primary_sha256,s.primary_sha256);
for(let i=160;i<176;i++) core.saveDecision(restored,i,vote(pack.packets[i]));
const content=core.exportLines(restored);
const rows=content.trim().split("\n").map(JSON.parse);
assert.equal(rows.length,176);
assert.equal(new Set(rows.map(r=>r.blind_id)).size,176);
assert(rows.every(r=>r.primary_sha256===restored.primary_sha256));
process.stdout.write(content);
