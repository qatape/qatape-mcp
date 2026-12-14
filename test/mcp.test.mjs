import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleJsonRpcMessage } from '../src/index.mjs';
import {
  runAuditSupabaseRlsSql,
  runCheckAppStoreRejectionRisk,
  runGeneratePrelaunchBadge,
  runScanPrelaunchUrl,
} from '../src/tools.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('audit_supabase_rls_sql flags missing RLS, permissive USING (true), and hardcoded secrets', () => {
  const unsafeSql = `
    CREATE TABLE public.invoices (id uuid primary key, user_id uuid, amount int);
    CREATE TABLE public.profiles (id uuid primary key);
    ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "open write" ON public.profiles FOR ALL TO anon USING (true) WITH CHECK (true);
    CREATE FUNCTION public.sync_user() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;
  `;
  const res = runAuditSupabaseRlsSql({ sql: unsafeSql });
  assert.ok(res.structured.score < 50);
  const codes = res.structured.findings.map((f) => f.code);
  assert.ok(codes.includes('RLS_DISABLED'));
  assert.ok(codes.includes('PERMISSIVE_WRITE_POLICY'));
  assert.ok(codes.includes('DEFINER_NO_SEARCH_PATH'));

  const safeSql = `
    CREATE TABLE public.notes (id uuid primary key, user_id uuid);
    ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "own notes" ON public.notes FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  `;
  const cleanRes = runAuditSupabaseRlsSql({ sql: safeSql });
  assert.equal(cleanRes.structured.score, 100);
  assert.equal(cleanRes.structured.findingCount, 0);
});

test('check_app_store_rejection_risk catches 5.1.1(v), 3.1.1, and 4.2 risks', () => {
  const highRisk = runCheckAppStoreRejectionRisk({
    has_account_creation: true,
    has_in_app_account_deletion: false,
    uses_external_stripe_for_digital_goods: true,
    is_webview_wrapper: true,
    has_demo_credentials_for_review: false,
  });
  assert.equal(highRisk.structured.riskLevel, 'HIGH');
  assert.equal(highRisk.structured.flagCount, 4);

  const lowRisk = runCheckAppStoreRejectionRisk({
    has_account_creation: true,
    has_in_app_account_deletion: true,
    uses_external_stripe_for_digital_goods: false,
    is_webview_wrapper: false,
    has_demo_credentials_for_review: true,
  });
  assert.equal(lowRisk.structured.riskLevel, 'LOW');
  assert.equal(lowRisk.structured.flagCount, 0);
});

test('generate_prelaunch_badge builds score and verified SVG badge links', () => {
  const scored = runGeneratePrelaunchBadge({ host: 'https://staging.example.com/pricing', score: 92 });
  assert.equal(scored.structured.host, 'staging.example.com');
  assert.equal(scored.structured.badgeUrl, 'https://qatape.com/api/badge.svg?host=staging.example.com&score=92');
  assert.match(scored.structured.markdown, /qatape\.com\/api\/badge\.svg/);

  const verified = runGeneratePrelaunchBadge({ host: 'example.com' });
  assert.equal(verified.structured.badgeUrl, 'https://qatape.com/api/badge.svg?host=example.com&mode=verified');
});

test('scan_prelaunch_url parses scanner API payload cleanly', async () => {
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({
      ok: true,
      scannedUrl: 'https://example.com/',
      scannedHost: 'example.com',
      httpStatus: 200,
      bundlesScanned: 2,
      score: 88,
      supabaseDetected: false,
      checks: [
        { id: 'secrets', label: 'Secret Scan', status: 'pass', detail: 'Clean.' },
      ],
      fixPrompt: 'All checks passed.',
    }),
  });
  const res = await runScanPrelaunchUrl({ url: 'example.com', min_score: 75 }, mockFetch);
  assert.equal(res.structured.passed, true);
  assert.equal(res.structured.score, 88);
  assert.match(res.text, /Score: 88\/100 \(PASS/);
});

test('JSON-RPC lifecycle works end-to-end over stdio child process', async () => {
  const initResp = await handleJsonRpcMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-03-26' },
  });
  assert.equal(initResp.result.protocolVersion, '2025-03-26');
  assert.equal(initResp.result.serverInfo.name, 'qatape-mcp');

  const notifResp = await handleJsonRpcMessage({
    jsonrpc: '2.0',
    method: 'notifications/initialized',
  });
  assert.equal(notifResp, null);

  const serverPath = path.resolve(__dirname, '../src/index.mjs');
  const child = spawn(process.execPath, [serverPath], { stdio: ['pipe', 'pipe', 'pipe'] });

  const responses = [];
  await new Promise((resolve, reject) => {
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
      if (responses.length >= 3) {
        child.kill();
        resolve();
      }
    });
    child.on('error', reject);

    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'generate_prelaunch_badge', arguments: { host: 'qatape.com', score: 98 } } })}\n`);
    child.stdin.end();
  });

  assert.equal(responses.length, 3);
  assert.equal(responses[0].result.serverInfo.name, 'qatape-mcp');
  assert.equal(responses[1].result.tools.length, 4);
  assert.equal(responses[2].result.isError, false);
  assert.equal(responses[2].result.structuredContent.score, 98);
});
