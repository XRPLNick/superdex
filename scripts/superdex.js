#!/usr/bin/env node
'use strict';

/**
 * SuperDex One-Command Spin-Up & GitHub Release / Commit Update Notifier CLI
 *
 * Designed so ANY operator can self-host their own cross-chain SuperDex in a single
 * command and stay notified automatically whenever upstream updates land on GitHub.
 *
 * Commands:
 *   npm run up                                    Instant self-hosted terminal (< 2s)
 *   npm run up -- --mode local                    5-node local Docker/Podman BFT cluster + UI (~15s)
 *   npm run up -- --mode evernode                 Autonomous Safe Enclave Evernode Mainnet deploy
 *   npm run check-update                          Compare local git SHA & version against GitHub
 *   npm run check-update -- --webhook <URL>       Post Discord/Slack/webhook alert when updates land
 *   npm run update                                Pull latest commit & rebuild sealed contract + web UI
 */

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const { httpRequest } = require('../src/bridge/rpc-adapters');
const { createSashimonoWebServer, sha256Hex } = require('../deploy/sashimono-web-daemon');
const { buildWebBundle } = require('./build-web');
const { buildContract } = require('./build-contract');

const ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT, 'web');
const PKG_PATH = path.join(ROOT, 'package.json');
const DEFAULT_REPO = 'XRPLNick/superdex';
const DEFAULT_BRANCH = 'main';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ico': 'image/x-icon',
};

function printHelp() {
  console.log([
    'SuperDex One-Command Launcher & GitHub Update Notifier',
    '',
    'Usage:',
    '  node scripts/superdex.js up [--mode sandbox|local|evernode] [--port 8420] [--host 127.0.0.1]',
    '                              [--quorum-profile production|sovereign|compact|standard|canary] [--replicas 2..15]',
    '                              [--domain <fqdn>] [--cloudflare-token <tok>] [--cloudflare-zone-id <id>] [--skip-dns-check]',
    '                              [--days 14 | --moments 336] [--fee-bps 25] [--federation-peers URL1,URL2,...]',
    '                              [--show-operator-token] [--no-auto-renew] [--deploy-only] [--teardown] [--assets ALL|BTC,XMR,EVR,...]',
    '  node scripts/superdex.js extend-lease [--days 14 | --moments 336]',
    '  node scripts/superdex.js operator [--port 8420] [--host 127.0.0.1]',
    '  node scripts/superdex.js operator-token [--json]',
    '  node scripts/superdex.js solver [--peers URL1,URL2,...] [--preset evr-boost] [--no-xahau-discovery] [--min-edge-bps 15] [--min-quorum 3]',
    '  node scripts/superdex.js check-update [--repo XRPLNick/superdex] [--branch main]',
    '                                        [--webhook <URL>] [--watch-sec <N>] [--json]',
    '  node scripts/superdex.js update [--dry-run]',
    '',
    'Quick npm shortcuts:',
    '  npm run up                             Start self-hosted web terminal immediately (< 2s)',
    '  npm run up -- --mode local             Launch 5-node local BFT HotPocket cluster + web UI (~15s)',
    '  npm run up -- --mode evernode          All-in-one Evernode Mainnet deploy (14-day default lease + Web UI + /operator)',
    '  npm run up -- --mode evernode --domain dex.example.com  Deploy with single round-robin cluster domain (port 443)',
    '  npm run up -- --mode evernode --teardown Terminate active Evernode Mainnet leases & reclaim XAH reserves',
    '  npm run lease:extend                   Extend all active Evernode validator leases in-place (+14 days default)',
    '  npm run solver                         Join the global Federated Solver Network (auto-discovers clusters via Xahau)',
    '  npm run solver:evr-boost               Start turnkey EVR Boost Anchor Solver (5 bps spread, XAH JIT funding)',
    '  npm run operator                       Launch Private Operator Dashboard (/operator) with 256-bit token',
    '  npm run operator:token                 Display your Operator Dashboard login token & active /operator URLs',
    '  npm run check-update                   Check if XRPLNick/superdex has new commits or releases',
    '  npm run update                         Fast-forward pull & rebuild sealed contract + web bundle',
  ].join('\n'));
}

function parseSuperdexCli(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const cmd = args[0] && !args[0].startsWith('-') ? args[0].toLowerCase() : 'up';
  const startIdx = args[0] && !args[0].startsWith('-') ? 1 : 0;
  const opts = {
    cmd,
    help: false,
    mode: 'sandbox',
    port: 8420,
    host: '127.0.0.1',
    assets: 'ALL',
    feeBps: 25,
    replicas: null,
    quorumProfile: 'production',
    federationPeers: [],
    moments: 336,
    momentsExplicit: false,
    days: null,
    autoRenew: true,
    domain: null,
    cloudflareToken: process.env.CLOUDFLARE_API_TOKEN || null,
    cloudflareZoneId: process.env.CLOUDFLARE_ZONE_ID || null,
    skipDnsCheck: false,
    showOperatorToken: false,
    privateCluster: process.env.SUPERDEX_PRIVATE_CLUSTER === '1',
    forceLocalSolver: false,
    soloSolver: false,
    enableXahauDiscovery: true,
    minEdgeBps: 15,
    minQuorum: 3,
    preset: null,
    evrBoost: false,
    intervalMs: 10000,
    deployOnly: false,
    solverOnly: false,
    teardown: false,
    repo: process.env.SUPERDEX_GITHUB_REPO || DEFAULT_REPO,
    branch: process.env.SUPERDEX_GITHUB_BRANCH || DEFAULT_BRANCH,
    apiBase: process.env.SUPERDEX_GITHUB_API_BASE || 'https://api.github.com',
    webhook: process.env.SUPERDEX_UPDATE_WEBHOOK || null,
    watchSec: 0,
    json: false,
    dryRun: false,
  };
  for (let i = startIdx; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--mode' && args[i + 1]) opts.mode = String(args[++i]).toLowerCase();
    else if (a === '--port' && args[i + 1]) opts.port = Number(args[++i]);
    else if (a === '--host' && args[i + 1]) opts.host = String(args[++i]);
    else if (a === '--assets' && args[i + 1]) opts.assets = String(args[++i]);
    else if (a === '--fee-bps' && args[i + 1]) opts.feeBps = Number(args[++i]);
    else if (a === '--replicas' && args[i + 1]) opts.replicas = Number(args[++i]);
    else if (a === '--quorum-profile' && args[i + 1]) opts.quorumProfile = String(args[++i]).trim().toLowerCase();
    else if ((a === '--federation-peers' || a === '--peers') && args[i + 1]) {
      opts.federationPeers = String(args[++i]).split(',').map((s) => s.trim()).filter(Boolean);
    }
    else if (a === '--no-xahau-discovery') opts.enableXahauDiscovery = false;
    else if (a === '--private-cluster') opts.privateCluster = true;
    else if (a === '--force-local-solver') opts.forceLocalSolver = true;
    else if (a === '--solo-solver') opts.soloSolver = true;
    else if (a === '--min-edge-bps' && args[i + 1]) opts.minEdgeBps = Math.max(0, Number(args[++i]));
    else if (a === '--min-quorum' && args[i + 1]) opts.minQuorum = Math.max(1, Number(args[++i]));
    else if (a === '--preset' && args[i + 1]) opts.preset = String(args[++i]).trim().toLowerCase();
    else if (a === '--evr-boost') {
      opts.preset = 'evr-boost';
      opts.evrBoost = true;
    }
    else if (a === '--interval-ms' && args[i + 1]) opts.intervalMs = Math.max(3000, Number(args[++i]));
    else if (a === '--days' && args[i + 1]) opts.days = Number(args[++i]);
    else if (a === '--moments' && args[i + 1]) {
      opts.moments = Number(args[++i]);
      opts.momentsExplicit = true;
    }
    else if (a === '--no-auto-renew') opts.autoRenew = false;
    else if (a === '--domain' && args[i + 1]) opts.domain = String(args[++i]).trim();
    else if (a === '--cloudflare-token' && args[i + 1]) opts.cloudflareToken = String(args[++i]).trim();
    else if (a === '--cloudflare-zone-id' && args[i + 1]) opts.cloudflareZoneId = String(args[++i]).trim();
    else if (a === '--skip-dns-check') opts.skipDnsCheck = true;
    else if (a === '--show-operator-token') opts.showOperatorToken = true;
    else if (a === '--deploy-only') opts.deployOnly = true;
    else if (a === '--solver-only') opts.solverOnly = true;
    else if (a === '--teardown') opts.teardown = true;
    else if (a === '--repo' && args[i + 1]) opts.repo = String(args[++i]);
    else if (a === '--branch' && args[i + 1]) opts.branch = String(args[++i]);
    else if (a === '--api-base' && args[i + 1]) opts.apiBase = String(args[++i]);
    else if (a === '--webhook' && args[i + 1]) opts.webhook = String(args[++i]);
    else if (a === '--watch-sec' && args[i + 1]) opts.watchSec = Math.max(0, Number(args[++i]));
    else if (a === '--json') opts.json = true;
    else if (a === '--dry-run') opts.dryRun = true;
  }
  if (!opts.momentsExplicit && Number.isFinite(opts.days) && opts.days > 0) {
    opts.moments = Math.max(1, Math.min(4320, Math.round(opts.days * 24)));
  }
  return opts;
}

function readLocalGitSha(rootDir = ROOT) {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return null;
  }
}

function readLocalPackageVersion(rootDir = ROOT) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
    return pkg.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function buildOperatorMeta({
  rootDir = ROOT,
  mode = 'sandbox',
  assets = 'ALL',
  feeBps = 15,
  repo = DEFAULT_REPO,
  branch = DEFAULT_BRANCH,
  endpoints = [],
} = {}) {
  return {
    name: 'superdex',
    version: readLocalPackageVersion(rootDir),
    commitSha: readLocalGitSha(rootDir),
    repo,
    branch,
    mode,
    assets: assets === 'ALL' ? 'ALL' : String(assets).split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
    feeBps: Number(feeBps),
    endpoints,
    startedAt: new Date().toISOString(),
  };
}

/**
 * Compares the local SuperDex checkout against GitHub commits + latest release.
 * Optionally POSTs a Discord/Slack/generic JSON webhook alert when an update is available.
 */
async function checkGithubUpdate({
  rootDir = ROOT,
  repo = DEFAULT_REPO,
  branch = DEFAULT_BRANCH,
  apiBase = 'https://api.github.com',
  localSha = undefined,
  localVersion = undefined,
  webhook = null,
  httpReq = httpRequest,
  timeoutMs = 8000,
} = {}) {
  const base = String(apiBase).replace(/\/+$/, '');
  const curSha = localSha !== undefined ? localSha : readLocalGitSha(rootDir);
  const curVer = localVersion !== undefined ? localVersion : readLocalPackageVersion(rootDir);

  const ghHeaders = {
    Accept: 'application/vnd.github+json',
    'User-Agent': `superdex-operator/${curVer}`,
  };

  const commitRes = await httpReq(`${base}/repos/${repo}/commits/${encodeURIComponent(branch)}`, {
    method: 'GET',
    headers: ghHeaders,
    timeoutMs,
  });
  if (commitRes.statusCode < 200 || commitRes.statusCode >= 300) {
    throw new Error(`GitHub commits lookup failed: HTTP ${commitRes.statusCode}`);
  }
  const commitJson = JSON.parse(commitRes.text || '{}');
  const remoteSha = String(commitJson?.sha || '').trim() || null;
  const latestCommitMessage = String(commitJson?.commit?.message || '').split('\n')[0] || '';
  const latestCommitDate = commitJson?.commit?.committer?.date || commitJson?.commit?.author?.date || null;
  const latestCommitAuthor = commitJson?.commit?.author?.name || null;

  let latestRelease = null;
  try {
    const relRes = await httpReq(`${base}/repos/${repo}/releases/latest`, {
      method: 'GET',
      headers: ghHeaders,
      timeoutMs,
    });
    if (relRes.statusCode >= 200 && relRes.statusCode < 300) {
      const rel = JSON.parse(relRes.text || '{}');
      latestRelease = {
        tagName: rel.tag_name || null,
        name: rel.name || null,
        publishedAt: rel.published_at || null,
        htmlUrl: rel.html_url || null,
      };
    }
  } catch {
    // 404 or no releases yet is normal when tracking branch commits
  }

  const upToDate = Boolean(curSha && remoteSha && curSha.toLowerCase() === remoteSha.toLowerCase());
  const report = {
    ok: true,
    repo,
    branch,
    upToDate,
    status: upToDate ? 'UP_TO_DATE' : 'UPDATE_AVAILABLE',
    localVersion: curVer,
    localSha: curSha,
    remoteSha,
    latestCommitMessage,
    latestCommitDate,
    latestCommitAuthor,
    latestRelease,
    upgradeCommand: 'npm run update',
    webhookDelivered: false,
  };

  if (!upToDate && webhook) {
    const summary = `[SuperDex Update Available] ${repo}@${branch}: ${curSha ? curSha.slice(0, 7) : 'unknown'} -> ${remoteSha ? remoteSha.slice(0, 7) : 'unknown'} ("${latestCommitMessage}"). Run: npm run update`;
    const whRes = await httpReq(webhook, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content: summary,
        text: summary,
        repo,
        branch,
        localSha: curSha,
        remoteSha,
        latestCommitMessage,
        upgradeCommand: 'npm run update',
      }),
      timeoutMs,
    });
    report.webhookDelivered = whRes.statusCode >= 200 && whRes.statusCode < 300;
  }

  return report;
}

function startStaticWebServer({ host = '127.0.0.1', port = 8420, meta }) {
  const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');
  const daemon = createSashimonoWebServer({
    webDir: WEB_DIR,
    clusterWebMeta: meta || {},
  });
  return daemon.listen(port, host).then(() => {
    const srv = daemon.server;
    const origClose = srv.close.bind(srv);
    srv.close = (cb) => {
      daemon.close().then(() => {
        if (typeof cb === 'function') cb();
      });
      return srv;
    };
    srv._origClose = origClose;
    return srv;
  });
}

function readActiveClusterEndpoints(mode) {
  const candidates = mode === 'evernode'
    ? [path.join(ROOT, 'deploy', 'mainnet', 'out', 'cluster.mainnet.json')]
    : [path.join(ROOT, '.local-cluster', 'cluster.json')];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (Array.isArray(data?.nodes)) {
        return data.nodes.map((n) => n.wsUrl).filter(Boolean);
      }
    } catch {
      // ignore parse errors
    }
  }
  return [];
}

async function runUp(opts) {
  console.log('========================================================================');
  console.log(`  SUPERDEX — One-Command Self-Hosted Launcher (mode=${opts.mode})`);
  console.log('========================================================================');

  const webBundlePath = path.join(WEB_DIR, 'superdex-browser.js');
  if (!fs.existsSync(webBundlePath)) {
    const info = buildWebBundle({ rootDir: ROOT });
    console.log(`[1/3] Built serverless browser bundle (${info.kb} KiB)`);
  } else {
    console.log('[1/3] Serverless browser bundle ready (web/superdex-browser.js)');
  }

  if (opts.mode === 'local') {
    console.log('[2/3] Launching 5-node local HotPocket BFT cluster...');
    const r = spawnSync(process.execPath, [path.join(ROOT, 'deploy', 'local', 'run-cluster.js'), '--keep-up'], {
      cwd: ROOT,
      stdio: 'inherit',
    });
    if (r.status !== 0) {
      throw new Error(`Local cluster startup exited with code ${r.status}`);
    }
  } else if (opts.mode === 'evernode') {
    const { spinupEvernode } = require('../deploy/mainnet/spinup-evernode');
    await spinupEvernode({
      replicas: opts.replicas,
      quorumProfile: opts.quorumProfile,
      moments: opts.moments,
      days: opts.days,
      autoRenew: opts.autoRenew,
      feeBps: opts.feeBps,
      domain: opts.domain,
      cloudflareToken: opts.cloudflareToken,
      cloudflareZoneId: opts.cloudflareZoneId,
      skipDnsCheck: opts.skipDnsCheck,
      showOperatorToken: opts.showOperatorToken,
      privateCluster: opts.privateCluster,
      forceLocalSolver: opts.forceLocalSolver,
      soloSolver: opts.soloSolver,
      federationPeers: opts.federationPeers,
      deployOnly: opts.deployOnly,
      solverOnly: opts.solverOnly,
      teardown: opts.teardown,
    });
    return;
  } else {
    console.log('[2/3] Sandbox instant mode — zero Docker, zero pre-funded vaults required');
  }

  const endpoints = readActiveClusterEndpoints(opts.mode);
  const meta = buildOperatorMeta({
    rootDir: ROOT,
    mode: opts.mode,
    assets: opts.assets,
    feeBps: opts.feeBps,
    repo: opts.repo,
    branch: opts.branch,
    endpoints,
  });

  if (opts.mode === 'evernode') {
    const clusterFile = path.join(ROOT, 'deploy', 'mainnet', 'out', 'cluster.mainnet.json');
    if (fs.existsSync(clusterFile)) {
      try {
        const c = JSON.parse(fs.readFileSync(clusterFile, 'utf8'));
        const webUrls = (c.nodes || []).map((n) => n.webUrl).filter(Boolean);
        if (webUrls.length > 0) {
          console.log('[3/3] All-in-one Evernode-hosted SuperDex Web Terminal URLs:');
          for (const u of webUrls) {
            console.log(`      Public Trading UI  : ${u}/`);
            console.log(`      Private Operator UI: ${u}/operator`);
          }
          return;
        }
      } catch {
        // fall through to local server
      }
    }
  }

  await startStaticWebServer({ host: opts.host, port: opts.port, meta });
  console.log(`[3/3] Self-hosted SuperDex Terminal live at: http://${opts.host}:${opts.port}/`);
  console.log(`      Operator metadata endpoint:            http://${opts.host}:${opts.port}/superdex-meta.json`);
  console.log(`      Private Operator Dashboard:            npm run operator`);
  console.log(`      Check upstream GitHub updates anytime: npm run check-update`);
  console.log('      Press Ctrl+C to stop.');
}

async function runOperator(opts) {
  const tokenFile = path.join(ROOT, '.superdex-operator-token');
  let token = '';
  if (fs.existsSync(tokenFile)) {
    token = fs.readFileSync(tokenFile, 'utf8').trim();
  }
  if (!token || token.length < 32) {
    token = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(tokenFile, `${token}\n`, { mode: 0o600 });
    fs.chmodSync(tokenFile, 0o600);
  }
  const clusterFile = path.join(ROOT, 'deploy', 'mainnet', 'out', 'cluster.mainnet.json');
  let clusterData = null;
  if (fs.existsSync(clusterFile)) {
    try { clusterData = JSON.parse(fs.readFileSync(clusterFile, 'utf8')); } catch {}
  }
  const endpoints = clusterData?.nodes
    ? clusterData.nodes.map((n) => n.wsUrl).filter(Boolean)
    : readActiveClusterEndpoints('local');
  const meta = {
    ...buildOperatorMeta({
      rootDir: ROOT,
      mode: clusterData ? 'evernode' : 'local',
      repo: opts.repo,
      branch: opts.branch,
      endpoints,
    }),
    clusterId: clusterData?.clusterId || 'superdex-local',
    operatorAddress: clusterData?.operatorAddress || null,
    quorumThreshold: clusterData?.quorumThreshold || Math.max(1, endpoints.length),
    nodes: (clusterData?.nodes || []).map((n) => ({
      index: n.index,
      hostAddress: n.hostAddress || null,
      uriTokenId: n.uriTokenId || null,
      leaseAmountEvr: n.leaseAmountEvr ?? 0.001,
      domain: n.domain,
      asn: n.asn,
      country: n.country,
      evrPanelVersion: n.evrPanelVersion,
      wsUrl: n.wsUrl,
      webUrl: n.webUrl,
      expiryMoment: n.expiryMoment,
      expiryTimestampMs: n.expiryTimestampMs || null,
    })),
  };
  const srv = createSashimonoWebServer({
    webDir: WEB_DIR,
    clusterWebMeta: meta,
    operatorTokenSha256: sha256Hex(token),
  });
  const info = await srv.listen(opts.port, opts.host);
  console.log('========================================================================');
  console.log('  SUPERDEX — Private Operator Dashboard');
  console.log('========================================================================');
  console.log(`  Public Trading Terminal : http://${info.host}:${info.port}/`);
  console.log(`  Private Operator Console: http://${info.host}:${info.port}/operator?token=${token}`);
  console.log(`  Token stored (0600)     : ${tokenFile}`);
  console.log('  Press Ctrl+C to stop.');
}

function runOperatorToken(opts) {
  const tokenFile = path.join(ROOT, '.superdex-operator-token');
  let token = '';
  if (fs.existsSync(tokenFile)) {
    token = fs.readFileSync(tokenFile, 'utf8').trim();
  }
  if (!token || token.length < 32) {
    token = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(tokenFile, `${token}\n`, { mode: 0o600 });
    fs.chmodSync(tokenFile, 0o600);
  }
  const clusterFile = path.join(ROOT, 'deploy', 'mainnet', 'out', 'cluster.mainnet.json');
  const walletsFile = path.join(ROOT, 'deploy', 'mainnet', 'out', 'wallets.mainnet.json');
  let clusterData = null;
  let walletsData = null;
  if (fs.existsSync(clusterFile)) {
    try { clusterData = JSON.parse(fs.readFileSync(clusterFile, 'utf8')); } catch {}
  }
  if (fs.existsSync(walletsFile)) {
    try { walletsData = JSON.parse(fs.readFileSync(walletsFile, 'utf8')); } catch {}
  }
  const customDomain = clusterData?.customDomain || clusterData?.webHosting?.customDomain || null;
  const validatorOperatorUrls = (clusterData?.nodes || [])
    .map((n) => (n?.webUrl ? `${n.webUrl}/operator` : null))
    .filter(Boolean);
  const out = {
    tokenFile,
    operatorToken: token,
    customDomain,
    roundRobinOperatorUrl: customDomain ? `https://${customDomain}/operator` : null,
    validatorOperatorUrls,
    instancePubKeyTxt: walletsData?.hpOwner?.publicKeyHex || clusterData?.ownerPublicKey || null,
  };
  if (opts.json) {
    console.log(JSON.stringify(out, null, 2));
    return out;
  }
  console.log('========================================================================');
  console.log('  SUPERDEX — Private Operator Dashboard Token');
  console.log('========================================================================');
  console.log(`  Operator Login Token (PRIVATE) : ${token}`);
  console.log(`  Token File (0600)              : ${tokenFile}`);
  if (out.roundRobinOperatorUrl) {
    console.log(`  Cluster Round-Robin /operator  : ${out.roundRobinOperatorUrl}`);
  }
  if (validatorOperatorUrls.length > 0) {
    console.log(`  Primary Validator /operator    : ${validatorOperatorUrls[0]}`);
  }
  if (out.instancePubKeyTxt) {
    console.log(`  Custom Domain DNS TXT Key      : ${out.instancePubKeyTxt}`);
  }
  console.log('  Note: Keep this token private; redact it before sharing terminal logs.');
  return out;
}

async function runCheckUpdate(opts) {
  const execOnce = async () => {
    const report = await checkGithubUpdate({
      rootDir: ROOT,
      repo: opts.repo,
      branch: opts.branch,
      apiBase: opts.apiBase,
      webhook: opts.webhook,
    });
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (report.upToDate) {
      console.log(`[SuperDex] UP TO DATE with ${report.repo}@${report.branch} (${report.remoteSha?.slice(0, 7)})`);
      console.log(`           Latest commit: "${report.latestCommitMessage}" (${report.latestCommitDate || 'n/a'})`);
    } else {
      console.log(`[SuperDex] UPDATE AVAILABLE on ${report.repo}@${report.branch}!`);
      console.log(`           Local SHA : ${report.localSha || 'none'}`);
      console.log(`           Remote SHA: ${report.remoteSha}`);
      console.log(`           Commit    : "${report.latestCommitMessage}" (${report.latestCommitDate || 'n/a'})`);
      if (report.latestRelease?.tagName) {
        console.log(`           Release   : ${report.latestRelease.tagName} (${report.latestRelease.htmlUrl || ''})`);
      }
      if (opts.webhook) {
        console.log(`           Webhook   : ${report.webhookDelivered ? 'alert delivered' : 'delivery failed'}`);
      }
      console.log('           Upgrade   : npm run update');
    }
    return report;
  };

  await execOnce();
  if (opts.watchSec > 0) {
    console.log(`[SuperDex] Watching ${opts.repo}@${opts.branch} every ${opts.watchSec}s...`);
    setInterval(() => {
      execOnce().catch((err) => console.error('[SuperDex] update poll failed:', err.message));
    }, opts.watchSec * 1000);
  }
}

async function runUpdate(opts) {
  const check = await checkGithubUpdate({
    rootDir: ROOT,
    repo: opts.repo,
    branch: opts.branch,
    apiBase: opts.apiBase,
  });
  if (check.upToDate) {
    console.log(`[SuperDex] Already up to date with ${check.repo}@${check.branch} (${check.remoteSha?.slice(0, 7)}).`);
    return;
  }
  console.log(`[SuperDex] Updating ${check.localSha?.slice(0, 7) || 'unknown'} -> ${check.remoteSha?.slice(0, 7)} ("${check.latestCommitMessage}")`);
  if (opts.dryRun) {
    console.log('[SuperDex] --dry-run set: skipping git pull and rebuild.');
    return;
  }
  execFileSync('git', ['pull', '--ff-only', 'origin', opts.branch], { cwd: ROOT, stdio: 'inherit' });
  const cBuilt = buildContract({ rootDir: ROOT });
  const wBuilt = buildWebBundle({ rootDir: ROOT });
  console.log(`[SuperDex] Rebuilt sealed contract dist/index.js (${cBuilt.totalKb} KiB, sha256=${cBuilt.codeHash.slice(0, 16)}...)`);
  console.log(`[SuperDex] Rebuilt serverless web bundle (${wBuilt.kb} KiB)`);
  const clusterFile = path.join(ROOT, 'deploy', 'mainnet', 'out', 'cluster.mainnet.json');
  if (fs.existsSync(clusterFile)) {
    console.log('[SuperDex] Active Evernode cluster detected! Run `npm run build:sashimono` and upload the new bundle to roll validators while keeping Safe Enclave FROST shares intact.');
  }
}

async function main() {
  const opts = parseSuperdexCli(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.cmd === 'check-update') {
    await runCheckUpdate(opts);
  } else if (opts.cmd === 'update') {
    await runUpdate(opts);
  } else if (opts.cmd === 'operator') {
    await runOperator(opts);
  } else if (opts.cmd === 'operator-token' || opts.cmd === 'token') {
    runOperatorToken(opts);
  } else if (opts.cmd === 'extend-lease' || opts.cmd === 'lease-extend') {
    const { extendActiveClusterLeases } = require('../deploy/mainnet/spinup-evernode');
    await extendActiveClusterLeases({
      days: opts.days ?? 14,
      moments: opts.momentsExplicit ? opts.moments : null,
    });
  } else if (opts.cmd === 'solver') {
    const { runStandaloneFederatedSolver } = require('../deploy/mainnet/spinup-evernode');
    await runStandaloneFederatedSolver({
      peerUrls: opts.federationPeers,
      enableXahauDiscovery: opts.enableXahauDiscovery,
      minEdgeBps: opts.minEdgeBps,
      minRemoteQuorumThreshold: opts.minQuorum,
      solverIntervalMs: opts.intervalMs,
      preset: opts.preset || (opts.evrBoost ? 'evr-boost' : null),
    });
  } else {
    await runUp(opts);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[SuperDex] Error:', err.message);
    process.exit(1);
  });
}

module.exports = {
  DEFAULT_REPO,
  DEFAULT_BRANCH,
  parseSuperdexCli,
  readLocalGitSha,
  readLocalPackageVersion,
  buildOperatorMeta,
  checkGithubUpdate,
};
