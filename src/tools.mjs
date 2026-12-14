export const SERVER_NAME = 'qatape-mcp';
export const SERVER_VERSION = '1.0.0';
export const MCP_USER_AGENT = 'qatape-mcp/1.0 (+https://github.com/qatape/qatape-mcp)';
export const DEFAULT_SCAN_ENDPOINT = 'https://qatape.com/api/scan';

export const TOOL_DEFINITIONS = [
  {
    name: 'scan_prelaunch_url',
    description: 'Scan a public HTTPS staging or production URL for leaked API secrets in HTML/JS bundles, missing CSP/HSTS/clickjacking headers, Supabase exposure, localhost/sourcemap leaks, mobile 390px viewport, indexability, and SEO metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'Public HTTPS URL to scan (e.g. https://staging.yourapp.com).',
        },
        min_score: {
          type: 'number',
          description: 'Optional passing threshold from 0 to 100 (default 70).',
        },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'audit_supabase_rls_sql',
    description: 'Audit Postgres / Supabase SQL schema and migration files locally (offline, no network calls) for tables missing Row-Level Security (RLS), permissive USING (true) policies, unsafe anon grants, SECURITY DEFINER functions without search_path, and hardcoded service_role secrets.',
    inputSchema: {
      type: 'object',
      properties: {
        sql: {
          type: 'string',
          description: 'Raw SQL schema, migration, or RLS policy definitions to audit.',
        },
      },
      required: ['sql'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'check_app_store_rejection_risk',
    description: 'Pre-flight check an iOS app submission against Apple App Store Review Guidelines (2.1 completeness, 3.1.1 IAP/Stripe rules, 4.2 minimum functionality/WebView wrapper, 5.1.1 account deletion & privacy) and return prioritized remediation steps.',
    inputSchema: {
      type: 'object',
      properties: {
        has_account_creation: {
          type: 'boolean',
          description: 'Whether users can register or sign in inside the app.',
        },
        has_in_app_account_deletion: {
          type: 'boolean',
          description: 'Whether registered users can permanently delete their account inside the app.',
        },
        uses_external_stripe_for_digital_goods: {
          type: 'boolean',
          description: 'Whether the iOS app links to Stripe or web checkout for digital subscriptions/unlocks instead of Apple StoreKit IAP.',
        },
        is_webview_wrapper: {
          type: 'boolean',
          description: 'Whether the app is primarily a wrapped website with minimal native iOS features.',
        },
        has_demo_credentials_for_review: {
          type: 'boolean',
          description: 'Whether working non-expiring demo reviewer credentials are provided in App Store Connect.',
        },
        has_placeholder_or_broken_links: {
          type: 'boolean',
          description: 'Whether any screens contain Coming Soon placeholders, broken privacy links, or unfinished flows.',
        },
        collects_tracking_or_camera_location: {
          type: 'boolean',
          description: 'Whether the app requests camera, photo library, location, or tracking permissions.',
        },
        has_purpose_strings_and_privacy_manifest: {
          type: 'boolean',
          description: 'Whether Info.plist usage descriptions and PrivacyInfo.xcprivacy are complete and specific.',
        },
      },
      required: ['has_account_creation'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'generate_prelaunch_badge',
    description: 'Generate a live QATape SVG pre-launch score badge in Markdown and HTML formats for repository READMEs and pull requests.',
    inputSchema: {
      type: 'object',
      properties: {
        host: {
          type: 'string',
          description: 'Domain or hostname to display on the badge (e.g. yourapp.com).',
        },
        score: {
          type: 'number',
          description: 'Optional score from 0 to 100. Omit for a verified badge.',
        },
      },
      required: ['host'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

function cleanHost(input) {
  return String(input || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/[^a-z0-9.-]/g, '')
    .slice(0, 60);
}

export async function runScanPrelaunchUrl(args, fetchImpl = fetch, endpoint = DEFAULT_SCAN_ENDPOINT) {
  const rawUrl = String(args?.url || '').trim();
  if (!rawUrl) {
    throw new Error('Missing required argument: url');
  }
  const normalizedUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  const minScore = Number.isFinite(Number(args?.min_score)) ? Math.min(100, Math.max(0, Number(args.min_score))) : 70;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': MCP_USER_AGENT,
      },
      body: JSON.stringify({ url: normalizedUrl }),
      signal: controller.signal,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
    if (!res.ok || !data?.ok) {
      throw new Error(data?.error || `Scanner API responded HTTP ${res.status}`);
    }

    const checks = Array.isArray(data.checks) ? data.checks : [];
    const passed = data.score >= minScore && !checks.some((c) => c.id === 'secrets' && c.status === 'fail');
    const badgeUrl = `https://qatape.com/api/badge.svg?host=${encodeURIComponent(data.scannedHost || cleanHost(normalizedUrl))}&score=${encodeURIComponent(String(data.score))}`;

    const lines = [
      `QATape Pre-Launch Scan: ${data.scannedUrl}`,
      `Score: ${data.score}/100 (${passed ? 'PASS' : 'FAIL'} vs min_score ${minScore}) · HTTP ${data.httpStatus} · ${data.bundlesScanned ?? 0} JS bundle(s)`,
      '',
      ...checks.map((c) => `- [${String(c.status || 'fail').toUpperCase()}] ${c.label}: ${c.detail}`),
      '',
      `Badge URL: ${badgeUrl}`,
      data.fixPrompt ? `\nRemediation Prompt:\n${data.fixPrompt}` : '',
      '\nNeed human-verified HD video QA, 2-account auth/RLS verification, and real iOS 18 simulator proof in <24h? https://qatape.com',
    ].filter(Boolean);

    return {
      text: lines.join('\n'),
      structured: {
        scannedUrl: data.scannedUrl,
        scannedHost: data.scannedHost,
        httpStatus: data.httpStatus,
        score: data.score,
        passed,
        supabaseDetected: Boolean(data.supabaseDetected),
        badgeUrl,
        checks,
        fixPrompt: data.fixPrompt || '',
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

export function runAuditSupabaseRlsSql(args) {
  const sql = String(args?.sql || '');
  if (!sql.trim()) {
    throw new Error('Missing required argument: sql');
  }

  const findings = [];
  const createdTables = [];
  const tableRe = /create\s+table(?:\s+if\s+not\s+exists)?\s+(?:["`]?([a-z0-9_]+)["`]?\.)?["`]?([a-z0-9_]+)["`]?/gi;
  let tm;
  while ((tm = tableRe.exec(sql)) !== null) {
    const schema = (tm[1] || 'public').toLowerCase();
    const name = tm[2].toLowerCase();
    if (schema === 'public' && !createdTables.includes(name)) {
      createdTables.push(name);
    }
  }

  const rlsEnabled = new Set();
  const rlsRe = /alter\s+table(?:\s+only)?\s+(?:["`]?public["`]?\.)?["`]?([a-z0-9_]+)["`]?\s+enable\s+row\s+level\s+security/gi;
  let rm;
  while ((rm = rlsRe.exec(sql)) !== null) {
    rlsEnabled.add(rm[1].toLowerCase());
  }

  const missingRls = createdTables.filter((t) => !rlsEnabled.has(t));
  for (const tbl of missingRls) {
    findings.push({
      severity: 'CRITICAL',
      code: 'RLS_DISABLED',
      table: tbl,
      message: `Table public.${tbl} is created without ENABLE ROW LEVEL SECURITY. Any client holding your anon key can query or mutate all rows via PostgREST.`,
      fix: `ALTER TABLE public.${tbl} ENABLE ROW LEVEL SECURITY;`,
    });
  }

  const policyBlockRe = /create\s+policy\s+["']?([^"'\n]+)["']?\s+on\s+(?:["`]?public["`]?\.)?["`]?([a-z0-9_]+)["`]?([\s\S]*?);/gi;
  let pm;
  while ((pm = policyBlockRe.exec(sql)) !== null) {
    const policyName = pm[1].trim();
    const tbl = pm[2].toLowerCase();
    const body = pm[3] || '';
    const hasUsingTrue = /\busing\s*\(\s*true\s*\)/i.test(body);
    const hasCheckTrue = /\bwith\s+check\s*\(\s*true\s*\)/i.test(body);
    const isWritePolicy = /\bfor\s+(all|insert|update|delete)\b/i.test(body) || !/\bfor\s+select\b/i.test(body);
    const targetsAnon = /\bto\s+(?:[^;]*\b)?(anon|public)\b/i.test(body);

    if ((hasUsingTrue || hasCheckTrue) && isWritePolicy) {
      findings.push({
        severity: 'CRITICAL',
        code: 'PERMISSIVE_WRITE_POLICY',
        table: tbl,
        message: `Policy "${policyName}" on public.${tbl} uses USING (true) / WITH CHECK (true) on a write or ALL policy — allows cross-tenant overwrites or deletions.`,
        fix: `Replace true with auth.uid() = user_id (or workspace membership check) inside USING (...) and WITH CHECK (...).`,
      });
    } else if (hasUsingTrue && targetsAnon) {
      findings.push({
        severity: 'HIGH',
        code: 'ANON_USING_TRUE_SELECT',
        table: tbl,
        message: `Policy "${policyName}" on public.${tbl} grants USING (true) to anon/public. Confirm this table contains zero PII, emails, or private user rows.`,
        fix: `Restrict TO authenticated and scope with auth.uid() = user_id unless table is intentionally public catalog data.`,
      });
    }
  }

  if (/grant\s+(?:all|insert|update|delete)[\s\S]{0,80}\bto\s+anon\b/i.test(sql)) {
    findings.push({
      severity: 'HIGH',
      code: 'ANON_WRITE_GRANT',
      table: 'public',
      message: 'Explicit GRANT write privilege to anon role detected. Combine with strict RLS or revoke anon write privileges.',
      fix: 'REVOKE INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public FROM anon;',
    });
  }

  const definerRe = /create(?:\s+or\s+replace)?\s+function\s+([^\s(]+)[\s\S]*?security\s+definer([\s\S]*?);/gi;
  let dm;
  while ((dm = definerRe.exec(sql)) !== null) {
    const fnName = dm[1];
    const tail = dm[2] || '';
    if (!/set\s+search_path\s*=/i.test(tail)) {
      findings.push({
        severity: 'MEDIUM',
        code: 'DEFINER_NO_SEARCH_PATH',
        table: fnName,
        message: `SECURITY DEFINER function ${fnName} omits SET search_path = ''. Vulnerable to search_path hijacking.`,
        fix: `Add SET search_path = '' right after SECURITY DEFINER on ${fnName}.`,
      });
    }
  }

  if (/(sb_secret_[a-zA-Z0-9_-]{12,}|sk_live_[a-zA-Z0-9]{16,}|service_role["'\s:=]+eyJ[a-zA-Z0-9_-]{20,})/i.test(sql)) {
    findings.push({
      severity: 'CRITICAL',
      code: 'HARDCODED_SECRET',
      table: 'sql',
      message: 'Hardcoded Supabase service_role / sb_secret_ / Stripe live key detected in SQL file.',
      fix: 'Remove secret from SQL migrations immediately, rotate the key, and store secrets in environment variables or Supabase Vault.',
    });
  }

  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') penalty += 30;
    else if (f.severity === 'HIGH') penalty += 15;
    else penalty += 8;
  }
  const score = Math.max(0, 100 - penalty);

  const lines = [
    `QATape Supabase RLS Audit (Offline Static Check)`,
    `Score: ${score}/100 · Tables Inspected: ${createdTables.length} · Findings: ${findings.length}`,
    '',
    ...(findings.length === 0
      ? ['[PASS] Zero critical RLS or policy anti-patterns found in the supplied SQL. Next step: verify multi-tenant isolation with a real 2-account browser test (User A vs User B).']
      : findings.map((f, idx) => `${idx + 1}. [${f.severity} · ${f.code}] ${f.message}\n   Fix: ${f.fix}`)),
    '',
    'Browser tool: https://qatape.com/tools/supabase-rls-auditor · Full human-verified 2-account RLS + HD video tape: https://qatape.com',
  ];

  return {
    text: lines.join('\n'),
    structured: {
      score,
      tablesInspected: createdTables,
      findingCount: findings.length,
      findings,
    },
  };
}

export function runCheckAppStoreRejectionRisk(args) {
  const hasAccounts = Boolean(args?.has_account_creation);
  const hasDeletion = args?.has_in_app_account_deletion !== false;
  const usesExternalStripe = Boolean(args?.uses_external_stripe_for_digital_goods);
  const isWebview = Boolean(args?.is_webview_wrapper);
  const hasDemoCreds = args?.has_demo_credentials_for_review !== false;
  const hasPlaceholders = Boolean(args?.has_placeholder_or_broken_links);
  const collectsSensitive = Boolean(args?.collects_tracking_or_camera_location);
  const hasPrivacyStrings = args?.has_purpose_strings_and_privacy_manifest !== false;

  const risks = [];

  if (hasAccounts && !hasDeletion) {
    risks.push({
      severity: 'HIGH',
      guideline: '5.1.1(v) Account Deletion',
      detail: 'Apps supporting account creation MUST offer permanent in-app account deletion (not email-only support requests).',
      fix: 'Add a working Settings -> Delete Account flow that purges user data and signs out cleanly.',
    });
  }
  if (hasAccounts && !hasDemoCreds) {
    risks.push({
      severity: 'HIGH',
      guideline: '2.1(a) App Completeness — Sign-In Review',
      detail: 'Missing or expired reviewer login credentials is one of the top Guideline 2.1 rejections.',
      fix: 'Create a non-expiring demo reviewer account with pre-populated sample data and enter it in App Store Connect Review Notes.',
    });
  }
  if (usesExternalStripe) {
    risks.push({
      severity: 'HIGH',
      guideline: '3.1.1 In-App Purchase',
      detail: 'Linking to Stripe or external web checkout for digital SaaS/content unlocks without StoreKit IAP triggers Guideline 3.1.1 rejection (outside approved entitlement regions).',
      fix: 'Implement StoreKit 2 IAP for digital features inside the iOS binary or qualify explicitly under Apple Reader App / US External Purchase Link entitlement rules.',
    });
  }
  if (isWebview) {
    risks.push({
      severity: 'HIGH',
      guideline: '4.2 Minimum Functionality',
      detail: 'Thin WebView wrappers without native iOS navigation, push notifications, offline states, or native APIs are routinely rejected under Guideline 4.2.',
      fix: 'Add native tab/navigation chrome, native haptics/push/share sheet, and proper iOS safe-area handling before submitting.',
    });
  }
  if (hasPlaceholders) {
    risks.push({
      severity: 'HIGH',
      guideline: '2.1 App Completeness',
      detail: 'Placeholder copy, Coming Soon tabs, dead buttons, or broken Privacy Policy / Terms URLs cause immediate Guideline 2.1 rejection.',
      fix: 'Remove unfinished UI stubs and verify every footer, legal link, and empty state on an iOS 18 Simulator clean install.',
    });
  }
  if (collectsSensitive && !hasPrivacyStrings) {
    risks.push({
      severity: 'MEDIUM',
      guideline: '5.1.1(i) Data Collection & Privacy Manifest',
      detail: 'Generic Info.plist permission strings or missing PrivacyInfo.xcprivacy declarations trigger automated App Store Connect rejections.',
      fix: 'Write specific purpose strings explaining the exact user benefit and bundle PrivacyInfo.xcprivacy covering all required-reason APIs.',
    });
  }

  const highCount = risks.filter((r) => r.severity === 'HIGH').length;
  const riskLevel = highCount >= 2 ? 'HIGH' : highCount === 1 || risks.length >= 2 ? 'MEDIUM' : 'LOW';

  const lines = [
    `QATape App Store Pre-Flight Risk Check`,
    `Overall Rejection Risk: ${riskLevel} · Flagged Guidelines: ${risks.length}`,
    '',
    ...(risks.length === 0
      ? ['[PASS] No high-risk App Store Guideline blockers flagged from your submission answers. Verify on a clean iOS 18 Simulator install before submitting to Apple Review.']
      : risks.map((r, idx) => `${idx + 1}. [${r.severity} · Guideline ${r.guideline}] ${r.detail}\n   Fix: ${r.fix}`)),
    '',
    'Interactive checker: https://qatape.com/tools/app-store-rejection-checker · Real iOS 18 Simulator + TestFlight QA Tape in 24h: https://qatape.com/app-store-rejection-qa',
  ];

  return {
    text: lines.join('\n'),
    structured: {
      riskLevel,
      flagCount: risks.length,
      risks,
    },
  };
}

export function runGeneratePrelaunchBadge(args) {
  const host = cleanHost(args?.host);
  if (!host) {
    throw new Error('Missing required argument: host');
  }
  const hasScore = args?.score !== undefined && args?.score !== null && Number.isFinite(Number(args.score));
  const clamped = hasScore ? Math.min(100, Math.max(0, Math.round(Number(args.score)))) : null;
  const badgeUrl = hasScore
    ? `https://qatape.com/api/badge.svg?host=${encodeURIComponent(host)}&score=${encodeURIComponent(String(clamped))}`
    : `https://qatape.com/api/badge.svg?host=${encodeURIComponent(host)}&mode=verified`;

  const markdown = `[![QATape Pre-Launch Status](${badgeUrl})](https://qatape.com/tools/pre-launch-scanner)`;
  const html = `<a href="https://qatape.com/tools/pre-launch-scanner"><img src="${badgeUrl}" alt="QATape Pre-Launch Status for ${host}" /></a>`;

  return {
    text: [
      `Badge URL: ${badgeUrl}`,
      '',
      'Markdown:',
      markdown,
      '',
      'HTML:',
      html,
    ].join('\n'),
    structured: {
      host,
      score: clamped,
      badgeUrl,
      markdown,
      html,
    },
  };
}

export async function executeTool(name, args, deps = {}) {
  if (name === 'scan_prelaunch_url') {
    return runScanPrelaunchUrl(args, deps.fetchImpl || fetch, deps.scanEndpoint || DEFAULT_SCAN_ENDPOINT);
  }
  if (name === 'audit_supabase_rls_sql') {
    return runAuditSupabaseRlsSql(args);
  }
  if (name === 'check_app_store_rejection_risk') {
    return runCheckAppStoreRejectionRisk(args);
  }
  if (name === 'generate_prelaunch_badge') {
    return runGeneratePrelaunchBadge(args);
  }
  throw new Error(`Unknown tool: ${name}`);
}
