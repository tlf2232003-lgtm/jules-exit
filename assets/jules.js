(function (global) {
  'use strict';

  const FREE_SESSION_LIMIT = 1;
  const SHUTDOWN_UTC = Date.UTC(2026, 11, 31, 23, 59, 59);

  const SECRET_RULES = [
    { id: 'openai', label: 'OpenAI Key', severity: 'HIGH', regex: /\bsk-(?:proj|svcacct|live|test)?-?[A-Za-z0-9_\-]{20,}\b/g },
    { id: 'anthropic', label: 'Anthropic Key', severity: 'HIGH', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b/g },
    { id: 'google', label: 'Google / Gemini Key', severity: 'HIGH', regex: /\bAIza[0-9A-Za-z_\-]{35}\b/g },
    { id: 'github', label: 'GitHub Token', severity: 'HIGH', regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g },
    { id: 'aws', label: 'AWS Access Key', severity: 'HIGH', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { id: 'db_uri', label: 'Database URI', severity: 'HIGH', regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/gi },
    { id: 'bearer', label: 'Bearer Token', severity: 'MEDIUM', regex: /\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)/g }
  ];

  function maskSecret(val) {
    const s = String(val);
    if (s.length <= 8) return s.slice(0, 2) + '***' + s.slice(-2);
    return s.slice(0, 6) + '...' + s.slice(-4);
  }

  function redactString(text) {
    if (typeof text !== 'string') return text;
    let out = text;
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      const tag = '[REDACTED_' + rule.id.toUpperCase() + ']';
      out = out.replace(rule.regex, (m) => (m.startsWith('Bearer ') ? 'Bearer ' + tag : tag));
    }
    return out;
  }

  function deepRedact(val) {
    if (typeof val === 'string') return redactString(val);
    if (Array.isArray(val)) return val.map(deepRedact);
    if (val && typeof val === 'object') {
      const res = {};
      for (const [k, v] of Object.entries(val)) res[k] = deepRedact(v);
      return res;
    }
    return val;
  }

  function scanTextSecrets(text, location, findings, seen) {
    if (typeof text !== 'string' || text.length < 12) return;
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(text)) !== null) {
        const key = rule.id + '|' + m[0] + '|' + location;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          type: rule.label,
          severity: rule.severity,
          masked: maskSecret(m[0]),
          location
        });
      }
    }
  }

  // --- Pure-JS ZIP Reader (Stored + Deflate) ---
  async function inflateRaw(bytes) {
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    return new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }

  async function readZipEntries(arrayBuffer) {
    const u8 = new Uint8Array(arrayBuffer);
    const dv = new DataView(arrayBuffer);
    let eocd = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd === -1) throw new Error('Invalid ZIP archive.');
    const count = dv.getUint16(eocd + 10, true);
    let cd = dv.getUint32(eocd + 16, true);
    const dec = new TextDecoder('utf-8');
    const out = [];
    for (let n = 0; n < count; n++) {
      if (dv.getUint32(cd, true) !== 0x02014b50) break;
      const method = dv.getUint16(cd + 10, true);
      const compSize = dv.getUint32(cd + 20, true);
      const nameLen = dv.getUint16(cd + 28, true);
      const extraLen = dv.getUint16(cd + 30, true);
      const commentLen = dv.getUint16(cd + 32, true);
      const lOff = dv.getUint32(cd + 42, true);
      const name = dec.decode(u8.subarray(cd + 46, cd + 46 + nameLen));
      cd += 46 + nameLen + extraLen + commentLen;
      if (name.endsWith('/') || name.startsWith('__MACOSX/')) continue;
      if (dv.getUint32(lOff, true) !== 0x04034b50) continue;
      const ln = dv.getUint16(lOff + 26, true);
      const le = dv.getUint16(lOff + 28, true);
      const data = u8.subarray(lOff + 30 + ln + le, lOff + 30 + ln + le + compSize);
      const raw = method === 0 ? data : (method === 8 ? await inflateRaw(data) : null);
      if (raw) out.push({ path: name, text: dec.decode(raw) });
    }
    return out;
  }

  // --- Pure-JS Uncompressed ZIP Writer ---
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  function buildZip(entries) {
    const enc = new TextEncoder();
    const localParts = [];
    const centralParts = [];
    let offset = 0;
    for (const e of entries) {
      const nb = enc.encode(e.name);
      const db = enc.encode(e.content);
      const crc = crc32(db);
      const lh = new ArrayBuffer(30 + nb.length);
      const lv = new DataView(lh);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, db.length, true);
      lv.setUint32(22, db.length, true);
      lv.setUint16(26, nb.length, true);
      new Uint8Array(lh, 30).set(nb);
      localParts.push(new Uint8Array(lh), db);

      const ch = new ArrayBuffer(46 + nb.length);
      const cv = new DataView(ch);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, db.length, true);
      cv.setUint32(24, db.length, true);
      cv.setUint16(28, nb.length, true);
      cv.setUint32(42, offset, true);
      new Uint8Array(ch, 46).set(nb);
      centralParts.push(new Uint8Array(ch));
      offset += lh.byteLength + db.length;
    }
    const cs = centralParts.reduce((s, p) => s + p.byteLength, 0);
    const eocd = new ArrayBuffer(22);
    const ev = new DataView(eocd);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, entries.length, true);
    ev.setUint16(10, entries.length, true);
    ev.setUint32(12, cs, true);
    ev.setUint32(16, offset, true);
    const out = new Uint8Array(offset + cs + 22);
    let pos = 0;
    for (const p of [...localParts, ...centralParts, new Uint8Array(eocd)]) {
      out.set(p, pos);
      pos += p.byteLength;
    }
    return out;
  }

  // --- Jules Export Analyzer ---
  function analyzeExportFiles(files) {
    const result = {
      filesCount: files.length,
      errorCount: null,
      errorSources: [],
      repos: [],
      sessions: [],
      memories: [],
      setupScripts: [],
      scheduledTasks: [],
      patches: [],
      envVars: {},
      secrets: [],
      auditChecks: []
    };
    const seenSecrets = new Set();

    for (const f of files) {
      const p = f.path;
      const lower = p.toLowerCase();
      scanTextSecrets(f.text, p, result.secrets, seenSecrets);

      if (lower.endsWith('.patch') || lower.endsWith('.diff')) {
        result.patches.push({ path: p, content: f.text });
        continue;
      }

      if (lower.endsWith('.sh') || lower.includes('setup-script') || lower.includes('setup_script')) {
        if (!lower.endsWith('.json')) {
          result.setupScripts.push({ name: p.split('/').pop(), path: p, content: f.text });
          continue;
        }
      }

      if (lower.endsWith('.json')) {
        let parsed;
        try { parsed = JSON.parse(f.text); } catch (_) { continue; }

        if (parsed && typeof parsed === 'object') {
          if (typeof parsed.error_count === 'number') {
            result.errorCount = (result.errorCount || 0) + parsed.error_count;
            result.errorSources.push({ path: p, count: parsed.error_count, errors: parsed.errors || [] });
          }

          if (lower.includes('env-variable') || lower.includes('env_variable') || lower.endsWith('env.json')) {
            const entries = Array.isArray(parsed) ? parsed : (parsed.variables || parsed.env || parsed);
            if (Array.isArray(entries)) {
              entries.forEach((item) => {
                const k = item.key || item.name;
                const v = item.value !== undefined ? item.value : '';
                if (k) {
                  result.envVars[k] = String(v);
                  if (String(v).length > 0) {
                    const sk = 'env|' + k + '|' + p;
                    if (!seenSecrets.has(sk)) {
                      seenSecrets.add(sk);
                      result.secrets.push({ type: 'Env Var: ' + k, severity: 'HIGH', masked: maskSecret(v), location: p });
                    }
                  }
                }
              });
            } else if (entries && typeof entries === 'object') {
              Object.entries(entries).forEach(([k, v]) => {
                result.envVars[k] = String(v);
                if (String(v).length > 0) {
                  const sk = 'env|' + k + '|' + p;
                  if (!seenSecrets.has(sk)) {
                    seenSecrets.add(sk);
                    result.secrets.push({ type: 'Env Var: ' + k, severity: 'HIGH', masked: maskSecret(v), location: p });
                  }
                }
              });
            }
            continue;
          }

          if (lower.includes('repometadata') || lower.includes('repo-metadata') || lower.includes('repos.json') || Array.isArray(parsed.repositories)) {
            const arr = Array.isArray(parsed) ? parsed : (parsed.repositories || parsed.repos || [parsed]);
            arr.forEach((r) => {
              if (r && typeof r === 'object') {
                result.repos.push(r);
                if (r.setup_script || r.setupScript) {
                  result.setupScripts.push({ name: (r.name || 'repo') + '-setup.sh', path: p, content: r.setup_script || r.setupScript });
                }
              }
            });
          }

          if (lower.includes('memor') || Array.isArray(parsed.memories)) {
            const arr = Array.isArray(parsed) ? parsed : (parsed.memories || [parsed]);
            arr.forEach((m) => {
              const text = typeof m === 'string' ? m : (m.content || m.text || m.rule || JSON.stringify(m));
              if (text) result.memories.push({ path: p, text });
            });
          }

          if (lower.includes('schedule') || Array.isArray(parsed.scheduled_tasks) || Array.isArray(parsed.schedules)) {
            const arr = Array.isArray(parsed) ? parsed : (parsed.scheduled_tasks || parsed.schedules || [parsed]);
            arr.forEach((t) => { if (t && typeof t === 'object') result.scheduledTasks.push(t); });
          }

          if (lower.includes('session') || Array.isArray(parsed.sessions)) {
            const arr = Array.isArray(parsed) ? parsed : (parsed.sessions || [parsed]);
            arr.forEach((s, idx) => {
              if (!s || typeof s !== 'object') return;
              const id = s.id || s.session_id || ('session_' + (result.sessions.length + idx + 1));
              const title = s.title || s.prompt || s.name || ('Session ' + id);
              const plan = s.plan || s.steps || s.summary || '';
              const activities = s.activities || s.activity_log || s.messages || [];
              if (typeof s.patch === 'string' && s.patch.trim()) {
                result.patches.push({ path: id + '.patch', content: s.patch });
              }
              result.sessions.push({
                id: String(id),
                title: String(title),
                repo: s.repo || s.repository || '',
                plan,
                activitiesCount: Array.isArray(activities) ? activities.length : 0,
                sourcePath: p,
                raw: s
              });
            });
          }
        }
      }
    }

    // Build Integrity Audit Scorecard
    if (result.errorCount === 0) {
      result.auditChecks.push({ status: 'pass', title: 'Export Manifest error_count == 0', detail: 'Verified zero export errors across ' + result.errorSources.length + ' manifest file(s).' });
    } else if (result.errorCount > 0) {
      result.auditChecks.push({ status: 'fail', title: 'Non-Zero Export error_count (' + result.errorCount + ')', detail: 'Official migration docs require error_count: 0. Re-run your Jules export before Dec 31, 2026.' });
    } else {
      result.auditChecks.push({ status: 'warn', title: 'Export Manifest (error_count) Not Found', detail: 'No manifest JSON containing error_count was detected. Include the root export summary file to verify completeness.' });
    }

    result.auditChecks.push(
      result.repos.length > 0
        ? { status: 'pass', title: 'Repository Metadata Present (' + result.repos.length + ')', detail: 'Found repoMetadata entries for your connected GitHub repositories.' }
        : { status: 'warn', title: 'Missing repoMetadata', detail: 'No repoMetadata JSON found. Verify your export included repository configuration.' }
    );

    result.auditChecks.push(
      result.setupScripts.length > 0
        ? { status: 'pass', title: 'Setup Scripts Present (' + result.setupScripts.length + ')', detail: 'Captured environment setup scripts ready to embed into AGENTS.md & .cursorrules.' }
        : { status: 'warn', title: 'No Setup Scripts Detected', detail: 'If your repos used custom Jules environment setup scripts, check that they were exported.' }
    );

    const emptySessions = result.sessions.filter((s) => s.activitiesCount === 0 && !s.plan);
    if (result.sessions.length === 0) {
      result.auditChecks.push({ status: 'warn', title: 'No Sessions Found', detail: 'No session JSON records were detected in this archive.' });
    } else if (emptySessions.length > 0) {
      result.auditChecks.push({ status: 'warn', title: 'Sessions Found (' + result.sessions.length + ') — ' + emptySessions.length + ' Appear Empty', detail: emptySessions.length + ' session(s) have no plan or activity log entries. Double-check before Dec 31.' });
    } else {
      result.auditChecks.push({ status: 'pass', title: 'Sessions Complete (' + result.sessions.length + ')', detail: 'All ' + result.sessions.length + ' sessions include plan or activity records.' });
    }

    result.auditChecks.push(
      result.patches.length > 0
        ? { status: 'pass', title: 'Patches Extracted (' + result.patches.length + ')', detail: 'Found ' + result.patches.length + ' .patch/.diff file(s) ready to archive.' }
        : { status: 'warn', title: 'No .patch Files Found', detail: 'If you have unmerged Jules diffs, verify they are included or pushed to GitHub branches.' }
    );

    result.auditChecks.push(
      result.secrets.length === 0
        ? { status: 'pass', title: 'Zero Exposed Secrets Detected', detail: 'No raw API keys or env-variables.json values were flagged.' }
        : { status: 'fail', title: 'Secrets Found (' + result.secrets.length + ') — Scrub Before Committing', detail: 'Detected sensitive env values or API keys. Use the Redacted export and .env.example before pushing to Git.' }
    );

    return result;
  }

  // --- Migration File Generators ---
  function buildAgentsMd(data, redact) {
    const clean = redact ? deepRedact(data) : data;
    const lines = [
      '# AGENTS.md',
      '',
      '> Migrated offline from Google Jules via JulesExit before the Dec 31, 2026 shutdown.',
      ''
    ];
    if (clean.repos.length) {
      lines.push('## Repositories');
      clean.repos.forEach((r) => lines.push('- **' + (r.name || r.full_name || 'repo') + '**: ' + (r.default_branch ? 'default branch `' + r.default_branch + '`' : 'GitHub repository')));
      lines.push('');
    }
    if (clean.memories.length) {
      lines.push('## Project Memories & Conventions');
      clean.memories.forEach((m) => lines.push('- ' + m.text));
      lines.push('');
    }
    if (clean.setupScripts.length) {
      lines.push('## Environment Setup Commands');
      clean.setupScripts.forEach((s) => {
        lines.push('### `' + s.name + '`');
        lines.push('```bash');
        lines.push(s.content.trim());
        lines.push('```');
        lines.push('');
      });
    }
    if (clean.scheduledTasks.length) {
      lines.push('## Migrated Scheduled Tasks');
      clean.scheduledTasks.forEach((t) => lines.push('- **' + (t.name || t.id || 'Task') + '** (`' + (t.schedule || t.cron || 'manual') + '`): ' + (t.prompt || t.description || '')));
      lines.push('');
    }
    if (Object.keys(clean.envVars).length) {
      lines.push('## Required Environment Variables (Names Only)');
      Object.keys(clean.envVars).forEach((k) => lines.push('- `' + k + '`'));
      lines.push('');
    }
    return lines.join('\n') + '\n';
  }

  function buildCursorRules(data, redact) {
    const clean = redact ? deepRedact(data) : data;
    const lines = [
      '# Cursor Rules (Migrated from Google Jules)',
      '',
      '## Coding Conventions & Project Memories'
    ];
    if (clean.memories.length) {
      clean.memories.forEach((m) => lines.push('- ' + m.text));
    } else {
      lines.push('- Follow repository conventions and run tests before submitting changes.');
    }
    if (clean.setupScripts.length) {
      lines.push('', '## Setup & Verification Commands');
      clean.setupScripts.forEach((s) => {
        lines.push('# From ' + s.name);
        lines.push(s.content.trim());
      });
    }
    return lines.join('\n') + '\n';
  }

  function buildEnvExample(envVars) {
    const keys = Object.keys(envVars || {});
    if (!keys.length) return '# No environment variables detected in export.\n';
    return '# Generated offline by JulesExit — fill real values locally, never commit secrets.\n' +
      keys.map((k) => k + '=').join('\n') + '\n';
  }

  function buildAuditMarkdown(data) {
    const lines = [
      '# JulesExit — Offline Export Integrity Audit Report',
      '',
      '- Files scanned: ' + data.filesCount,
      '- `error_count`: ' + (data.errorCount === null ? 'Not found' : data.errorCount),
      '- Sessions: ' + data.sessions.length,
      '- Memories: ' + data.memories.length + ' | Setup Scripts: ' + data.setupScripts.length + ' | Patches: ' + data.patches.length,
      '- Secrets flagged: ' + data.secrets.length,
      '',
      '## Checks'
    ];
    data.auditChecks.forEach((c) => {
      lines.push('- **[' + c.status.toUpperCase() + ']** ' + c.title + ' — ' + c.detail);
    });
    return lines.join('\n') + '\n';
  }

  function buildMigrationZipEntries(data, isPro, redact) {
    const entries = [
      { name: 'AGENTS.md', content: buildAgentsMd(data, redact) },
      { name: '.cursorrules', content: buildCursorRules(data, redact) },
      { name: '.env.example', content: buildEnvExample(data.envVars) },
      { name: 'AUDIT-REPORT.md', content: buildAuditMarkdown(data) }
    ];
    const cleanScripts = redact ? deepRedact(data.setupScripts) : data.setupScripts;
    cleanScripts.forEach((s, i) => {
      entries.push({ name: 'setup-scripts/' + (s.name || ('setup-' + (i + 1) + '.sh')), content: s.content });
    });

    const sessionsSlice = isPro ? data.sessions : data.sessions.slice(0, FREE_SESSION_LIMIT);
    sessionsSlice.forEach((s, i) => {
      const cs = redact ? deepRedact(s) : s;
      const md = [
        '# Session: ' + cs.title,
        '',
        '- ID: `' + cs.id + '`',
        '- Repo: `' + (cs.repo || 'unknown') + '`',
        '- Activity entries: ' + cs.activitiesCount,
        '',
        '## Plan / Summary',
        typeof cs.plan === 'string' ? cs.plan : JSON.stringify(cs.plan, null, 2),
        ''
      ].join('\n');
      entries.push({ name: 'sessions/session-' + String(i + 1).padStart(2, '0') + '-' + cs.id.replace(/[^a-zA-Z0-9_-]/g, '') + '.md', content: md });
    });

    const cleanPatches = redact ? deepRedact(data.patches) : data.patches;
    cleanPatches.forEach((p, i) => {
      const fname = p.path.split('/').pop() || ('patch-' + (i + 1) + '.patch');
      entries.push({ name: 'patches/' + fname, content: p.content });
    });
    return entries;
  }

  // --- Sample Jules Export ---
  function generateSampleFiles() {
    return [
      {
        path: 'jules-export/export-summary.json',
        text: JSON.stringify({ exported_at: '2026-12-26T02:00:00Z', error_count: 1, errors: ['session_04: timeout fetching patch'] }, null, 2)
      },
      {
        path: 'jules-export/repoMetadata.json',
        text: JSON.stringify({ repositories: [{ name: 'acme/web-billing', default_branch: 'main', setup_script: 'npm ci && npm run db:migrate && npm test' }] }, null, 2)
      },
      {
        path: 'jules-export/env-variables.json',
        text: JSON.stringify({ OPENAI_API_KEY: 'sk-proj-EXAMPLE000000000000000000000001FAKE', DATABASE_URL: 'postgresql://admin:EXAMPLEPASS@db.internal:5432/prod', NODE_ENV: 'test' }, null, 2)
      },
      {
        path: 'jules-export/memories.json',
        text: JSON.stringify({ memories: ['Always run vitest before opening a PR.', 'Use pnpm for workspace scripts and never modify lockfiles manually.', 'Keep API route handlers pure and validated with zod.'] }, null, 2)
      },
      {
        path: 'jules-export/scheduled-tasks.json',
        text: JSON.stringify({ scheduled_tasks: [{ name: 'Weekly Dependency Audit', schedule: '0 9 * * 1', prompt: 'Check outdated packages and open a PR if tests pass.' }] }, null, 2)
      },
      {
        path: 'jules-export/sessions.json',
        text: JSON.stringify({
          sessions: [
            { id: 'sess_101', title: 'Fix Stripe webhook idempotency key check', repo: 'acme/web-billing', plan: '1. Add unique constraint on webhook_events.id\n2. Wrap handler in transaction\n3. Add regression test', activities: [{ role: 'agent', text: 'Updated handler with Bearer sk-ant-api03-EXAMPLE000000000000000000000002FAKE test stub' }] },
            { id: 'sess_102', title: 'Migrate Next.js middleware to edge runtime', repo: 'acme/web-billing', plan: '1. Replace Node crypto with Web Crypto\n2. Verify build', activities: [{ role: 'agent', text: 'Build passed.' }] },
            { id: 'sess_103', title: 'Add dark mode toggle to settings', repo: 'acme/web-billing', plan: '', activities: [] }
          ]
        }, null, 2)
      },
      {
        path: 'jules-export/patches/sess_101.patch',
        text: 'diff --git a/src/webhook.ts b/src/webhook.ts\n--- a/src/webhook.ts\n+++ b/src/webhook.ts\n@@ -1,3 +1,4 @@\n+// Ensure idempotency before processing\n export async function handleWebhook(evt: any) {\n'
      }
    ];
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      analyzeExportFiles,
      buildAgentsMd,
      buildCursorRules,
      buildEnvExample,
      buildMigrationZipEntries,
      buildZip,
      generateSampleFiles
    };
    return;
  }

  // --- Browser Controller ---
  const state = { data: null, isPro: false, activeTab: 'audit' };
  const $ = (id) => document.getElementById(id);

  function updateCountdown() {
    const diff = SHUTDOWN_UTC - Date.now();
    const el = $('countdown-pill');
    if (!el) return;
    if (diff <= 0) {
      el.textContent = 'Google Jules Shutdown Passed (Dec 31, 2026)';
      return;
    }
    const days = Math.floor(diff / 86400000);
    const hrs = Math.floor((diff % 86400000) / 3600000);
    const mins = Math.floor((diff % 3600000) / 60000);
    el.textContent = 'Jules Shutdown: ' + days + 'd ' + hrs + 'h ' + mins + 'm left';
  }

  function applyAffiliates() {
    const aff = global.AFFILIATES || {};
    if (aff.pro_pack && $('link-pro-pack')) {
      $('link-pro-pack').href = aff.pro_pack.url;
      $('link-pro-pack').textContent = aff.pro_pack.cta;
    }
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function downloadBlob(name, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function renderAll() {
    const d = state.data;
    if (!d) return;
    $('workspace').classList.remove('hidden');
    $('btn-clear').classList.remove('hidden');

    $('kpi-errors').textContent = d.errorCount === null ? 'N/A' : String(d.errorCount);
    const ec = $('kpi-error-card');
    ec.className = 'kpi-card ' + (d.errorCount === 0 ? 'is-ok' : (d.errorCount > 0 ? 'is-danger' : 'is-warn'));

    $('kpi-sessions').textContent = String(d.sessions.length);
    $('kpi-assets').textContent = String(d.memories.length + d.setupScripts.length);
    $('kpi-patches').textContent = String(d.patches.length);
    $('kpi-secrets').textContent = String(d.secrets.length);
    $('kpi-secrets-card').className = 'kpi-card ' + (d.secrets.length > 0 ? 'is-danger' : 'is-ok');

    $('badge-audit').textContent = String(d.auditChecks.length);
    $('badge-secrets').textContent = String(d.secrets.length);
    $('badge-sessions').textContent = String(d.sessions.length);

    const overLimit = !state.isPro && d.sessions.length > FREE_SESSION_LIMIT;
    $('free-limit-banner').classList.toggle('hidden', !overLimit);
    $('total-sessions-inline').textContent = String(d.sessions.length);
    $('sessions-sub').textContent = state.isPro
      ? 'Pro unlocked: showing all ' + d.sessions.length + ' sessions.'
      : 'Free mode previews the first session (1 of ' + d.sessions.length + '). Unlock Pro for all sessions.';

    // Audit list
    const al = $('audit-list');
    al.innerHTML = '';
    d.auditChecks.forEach((c) => {
      const div = document.createElement('div');
      div.className = 'audit-row ' + c.status;
      div.innerHTML =
        '<div><div class="audit-title">' + escapeHtml(c.title) + '</div><div class="audit-detail">' + escapeHtml(c.detail) + '</div></div>' +
        '<span class="audit-status ' + c.status + '">' + escapeHtml(c.status.toUpperCase()) + '</span>';
      al.appendChild(div);
    });

    // Secrets table
    const tbody = $('secrets-tbody');
    tbody.innerHTML = '';
    if (d.secrets.length === 0) {
      $('secrets-empty').classList.remove('hidden');
      $('secrets-table').classList.add('hidden');
    } else {
      $('secrets-empty').classList.add('hidden');
      $('secrets-table').classList.remove('hidden');
      d.secrets.forEach((s) => {
        const tr = document.createElement('tr');
        tr.innerHTML =
          '<td><strong>' + escapeHtml(s.type) + '</strong></td>' +
          '<td class="' + (s.severity === 'HIGH' ? 'sev-high' : 'sev-med') + '">' + escapeHtml(s.severity) + '</td>' +
          '<td><code>' + escapeHtml(s.masked) + '</code></td>' +
          '<td><code>' + escapeHtml(s.location) + '</code></td>';
        tbody.appendChild(tr);
      });
    }

    renderSessions();
  }

  function renderSessions() {
    const d = state.data;
    if (!d) return;
    const list = $('sessions-list');
    list.innerHTML = '';
    const maskOn = $('toggle-mask').checked;
    const slice = state.isPro ? d.sessions : d.sessions.slice(0, FREE_SESSION_LIMIT);
    if (!slice.length) {
      list.innerHTML = '<div class="muted">No session records found in this export.</div>';
      return;
    }
    slice.forEach((s) => {
      const raw = maskOn ? deepRedact(s.raw) : s.raw;
      const div = document.createElement('div');
      div.className = 'record-item';
      div.innerHTML =
        '<div class="record-head"><span class="record-title">' + escapeHtml(s.title) + '</span><span class="record-meta">' + escapeHtml(s.id + (s.repo ? ' • ' + s.repo : '')) + '</span></div>' +
        '<pre class="record-pre">' + escapeHtml(JSON.stringify(raw, null, 2)) + '</pre>';
      list.appendChild(div);
    });
  }

  async function ingestFileList(fileList) {
    if (!fileList || !fileList.length) return;
    $('status-line').textContent = 'Auditing files locally in browser memory...';
    const entries = [];
    for (const file of Array.from(fileList)) {
      const rel = file.webkitRelativePath || file.name;
      if (file.name.toLowerCase().endsWith('.zip')) {
        try {
          const zEntries = await readZipEntries(await file.arrayBuffer());
          zEntries.forEach((ze) => entries.push(ze));
        } catch (err) {
          $('status-line').textContent = 'ZIP error: ' + err.message;
          return;
        }
      } else {
        entries.push({ path: rel, text: await file.text() });
      }
    }
    state.data = analyzeExportFiles(entries);
    $('status-line').textContent = 'Audited ' + entries.length + ' file(s) offline — 0 bytes transmitted.';
    renderAll();
  }

  function bindEvents() {
    const dz = $('dropzone');
    const fi = $('file-input');
    const fdi = $('folder-input');

    $('btn-folder').addEventListener('click', (e) => { e.stopPropagation(); fdi.click(); });
    $('btn-files').addEventListener('click', (e) => { e.stopPropagation(); fi.click(); });
    $('btn-sample').addEventListener('click', (e) => {
      e.stopPropagation();
      state.data = analyzeExportFiles(generateSampleFiles());
      $('status-line').textContent = 'Loaded synthetic sample Jules export (error_count: 1, 3 sessions, 4 secrets flagged).';
      renderAll();
    });
    $('btn-clear').addEventListener('click', (e) => {
      e.stopPropagation();
      state.data = null;
      $('workspace').classList.add('hidden');
      $('btn-clear').classList.add('hidden');
      $('status-line').textContent = 'Cleared from memory.';
    });

    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('dragover'); ingestFileList(e.dataTransfer.files); });
    fi.addEventListener('change', () => { ingestFileList(fi.files); fi.value = ''; });
    fdi.addEventListener('change', () => { ingestFileList(fdi.files); fdi.value = ''; });

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTab = btn.dataset.tab;
        document.querySelectorAll('.tab').forEach((b) => { b.classList.toggle('active', b === btn); b.setAttribute('aria-selected', String(b === btn)); });
        document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
        $('panel-' + state.activeTab).classList.add('active');
      });
    });

    $('toggle-mask').addEventListener('change', renderSessions);
    $('btn-dl-audit').addEventListener('click', () => { if (state.data) downloadBlob('jules-audit-report.md', buildAuditMarkdown(state.data), 'text/markdown'); });
    $('btn-dl-env-example').addEventListener('click', () => { if (state.data) downloadBlob('.env.example', buildEnvExample(state.data.envVars), 'text/plain'); });
    $('btn-dl-redacted-env').addEventListener('click', () => {
      if (!state.data) return;
      const red = {};
      Object.keys(state.data.envVars).forEach((k) => { red[k] = '[REDACTED_' + k + ']'; });
      downloadBlob('env-variables.redacted.json', JSON.stringify(red, null, 2) + '\n', 'application/json');
    });
    $('btn-dl-agents').addEventListener('click', () => {
      if (state.data) downloadBlob('AGENTS.md', buildAgentsMd(state.data, $('toggle-export-redact').checked), 'text/markdown');
    });
    $('btn-dl-cursorrules').addEventListener('click', () => {
      if (state.data) downloadBlob('.cursorrules', buildCursorRules(state.data, $('toggle-export-redact').checked), 'text/plain');
    });
    $('btn-dl-bundle').addEventListener('click', () => {
      if (!state.data) return;
      const entries = buildMigrationZipEntries(state.data, state.isPro, $('toggle-export-redact').checked);
      downloadBlob('jules-migration-bundle.zip', buildZip(entries), 'application/zip');
    });

    $('btn-unlock-pro').addEventListener('click', () => {
      const code = ($('pro-key-input').value || '').trim().toUpperCase();
      if (/^JULES-PRO-[A-Z0-9]{4,}$/.test(code)) {
        state.isPro = true;
        $('pro-status').textContent = 'Pro unlocked locally! All sessions & exports enabled.';
        if (state.data) renderAll();
      } else {
        $('pro-status').textContent = 'Invalid format. Expected JULES-PRO-XXXX from your SellApp receipt.';
      }
    });
  }

  applyAffiliates();
  bindEvents();
  updateCountdown();
  setInterval(updateCountdown, 30000);
})(typeof window !== 'undefined' ? window : globalThis);
