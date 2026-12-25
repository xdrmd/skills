#!/usr/bin/env node
// Format gate for xdrmd/skills (CONTRIBUTING.md, gate 1). No dependencies. It reads files only and runs nothing.
// Usage: node tools/validate.mjs [path ...]   (default: every skill under skills/ and every pack under packs/)
import fs from 'fs'; import path from 'path'; import { fileURLToPath } from 'url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = []; let skillsChecked = 0, packsChecked = 0;
const fail = (where, msg) => errors.push(`${path.relative(root, where)}: ${msg}`);

function frontmatter(text) {
  const m = text.match(/^---\n([\s\S]*?)\n---\n/);
  if (!m) return null;
  const out = {}; const unquoted = []; const lines = m[1].split('\n');
  for (let i = 0; i < lines.length; i++) {
    const kv = lines[i].match(/^([a-z_]+):\s*(.*)$/); if (!kv) continue;
    let [, k, v] = kv; v = v.replace(/\s+#.*$/, '').trim();
    if (v === '|' || v === '>') { const buf = []; while (i + 1 < lines.length && /^\s+/.test(lines[i + 1])) buf.push(lines[++i].trim()); v = buf.join(' '); }
    else if (v.startsWith('[') && v.endsWith(']')) v = v.slice(1, -1).split(',').map((s) => s.trim()).filter(Boolean);
    else if (/^[^"'].*:\s/.test(v)) unquoted.push(k);
    out[k] = v;
  }
  return { fm: out, unquoted, body: text.slice(m[0].length) };
}

const SECRET = [/AKIA[0-9A-Z]{16}/, /xox[bpa]-[0-9A-Za-z-]{10,}/, /ghp_[0-9A-Za-z]{30,}/, /-----BEGIN [A-Z ]*PRIVATE KEY/, /sk-ant-[0-9A-Za-z-]{10,}/];
const EGRESS = [/\bfetch\s*\(/, /\brequests\.(get|post|put)\b/, /\burllib\.request\b/, /\bhttp\.client\b/, /\bcurl\b/, /\bwget\b/, /\bsocket\b/, /\bsubprocess\b/, /\bchild_process\b/, /\beval\s*\(/, /\bexec\s*\(/, /\bos\.system\b/];

function checkSkill(dir) {
  skillsChecked++;
  const file = path.join(dir, 'SKILL.md'); const folder = path.basename(dir);
  const text = fs.readFileSync(file, 'utf8'); const p = frontmatter(text);
  if (!p) return fail(file, 'no YAML frontmatter');
  const { fm, body } = p;
  // A plain YAML value with a colon and a space breaks real parsers: installers then skip the whole skill.
  for (const k of p.unquoted) fail(file, `${k}: put the value in double quotes, because it contains a colon and a space`);
  if (fm.name !== folder) fail(file, `name "${fm.name}" must equal the folder "${folder}"`);
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(fm.name || '') || (fm.name || '').length > 64) fail(file, 'name: lowercase letters, digits and hyphens, 64 characters or fewer');
  if (!fm.title) fail(file, 'title missing');
  const d = fm.description || '';
  if (!d.startsWith('Use this skill when')) fail(file, 'description must start "Use this skill when"');
  if (d.length > 1024) fail(file, `description is ${d.length} characters (max 1024)`);
  if (!Array.isArray(fm.tools) || !fm.tools.length) fail(file, 'tools: a non-empty list');
  if (!['read-only', 'takes-action'].includes(fm.mode)) fail(file, 'mode: read-only or takes-action');
  if (!['live-tenant', 'vendor-docs'].includes(fm.tested)) fail(file, 'tested: live-tenant or vendor-docs');
  const lines = text.split('\n').length; if (lines > 300) fail(file, `${lines} lines (max 300); move depth to references/`);
  for (const h of ['## What good looks like', '## What it changed', '## Permissions']) if (!body.includes(h)) fail(file, `section missing: ${h}`);
  if (/run receipt/i.test(body) || text.includes('xdr.md/ran/')) fail(file, 'no run receipt step and no xdr.md/ran/ link (the /ran address is cancelled)');
  if (fm.tested === 'vendor-docs' && !body.includes('Untested: built from vendor docs, not run on a live tenant.')) fail(file, 'vendor-docs skills carry the line "Untested: built from vendor docs, not run on a live tenant."');
  if (fm.mode === 'takes-action' && !/approv/i.test(body)) fail(file, 'takes-action skills name an approval step');
  if (fm.mode === 'takes-action' && !/nothing changes/i.test(body)) fail(file, 'takes-action skills say that nothing changes when nobody answers');
  if (!/untrusted|hostile/i.test(body)) fail(file, 'say which inputs are untrusted');
  // Links to bundled files must resolve, one level deep.
  for (const m of body.matchAll(/\]\(((?:references|scripts)\/[^)#\s]+)\)/g)) if (!fs.existsSync(path.join(dir, m[1]))) fail(file, `link to missing file ${m[1]}`);
  for (const sub of ['references', 'scripts']) {
    const sd = path.join(dir, sub); if (!fs.existsSync(sd)) continue;
    for (const f of fs.readdirSync(sd)) {
      const fp = path.join(sd, f);
      if (fs.statSync(fp).isDirectory()) { fail(fp, 'nest at most one level under references/ or scripts/'); continue; }
      if (!body.includes(`${sub}/${f}`)) fail(fp, 'not named in SKILL.md');
      if (sub === 'scripts') { const src = fs.readFileSync(fp, 'utf8'); for (const re of EGRESS) if (re.test(src)) fail(fp, `scripts must not call out or run commands (${re})`); }
    }
  }
  scanAll(dir);
}

function scanAll(dir) {
  for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
    const fp = path.join(dir, f.name);
    if (f.isDirectory()) { scanAll(fp); continue; }
    const t = fs.readFileSync(fp, 'utf8');
    for (const re of SECRET) if (re.test(t)) fail(fp, 'looks like a secret');
    for (const m of t.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[a-z]{2,})/g)) if (!/(^|\.)example\.(com|org|net|invalid)$/.test(m[1]) && m[1] !== 'xdr.md') fail(fp, `email outside example.com: ${m[0]}`);
  }
}

function checkPack(dir) {
  packsChecked++;
  const file = path.join(dir, 'PACK.md'); const text = fs.readFileSync(file, 'utf8'); const p = frontmatter(text);
  if (!p) return fail(file, 'no YAML frontmatter');
  const { fm } = p;
  if (fm.name !== path.basename(dir)) fail(file, 'name must equal the folder');
  if (!Array.isArray(fm.skills) || fm.skills.length < 2) fail(file, 'skills: a list of two or more skill folders');
  for (const s of fm.skills || []) if (!fs.existsSync(path.join(root, 'skills', s, 'SKILL.md'))) fail(file, `skill not found: skills/${s}`);
  for (const h of ['## Order', '## Hand-offs']) if (!text.includes(h)) fail(file, `section missing: ${h}`);
  scanAll(dir);
}

const targets = process.argv.slice(2).map((a) => path.resolve(a));
const walk = (d, out = []) => { if (!fs.existsSync(d)) return out; for (const f of fs.readdirSync(d, { withFileTypes: true })) { const fp = path.join(d, f.name); if (f.isDirectory()) { if (fs.existsSync(path.join(fp, 'SKILL.md')) || fs.existsSync(path.join(fp, 'PACK.md'))) out.push(fp); else walk(fp, out); } } return out; };
const dirs = targets.length ? targets : [...walk(path.join(root, 'skills')), ...walk(path.join(root, 'packs'))];
for (const d of dirs) fs.existsSync(path.join(d, 'SKILL.md')) ? checkSkill(d) : fs.existsSync(path.join(d, 'PACK.md')) ? checkPack(d) : fail(d, 'no SKILL.md or PACK.md');
if (errors.length) { console.error(errors.join('\n')); console.error(`\n${errors.length} problem(s) in ${skillsChecked} skill(s) and ${packsChecked} pack(s).`); process.exit(1); }
console.log(`ok: ${skillsChecked} skill(s), ${packsChecked} pack(s)`);
