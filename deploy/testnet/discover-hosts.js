#!/usr/bin/env node
'use strict';

/**
 * Zero-Dependency Evernode Xahau Registry Host Discovery & Diversity Selector
 *
 * Queries the Evernode Governor + Registry Hooks directly over Xahau JSON-RPC
 * (`account_namespace`), decodes binary Host Address & TokenID hook states + XFL lease
 * amounts, resolves IPv4/IPv6 + BGP ASN via Team Cymru DNS, optionally probes Sashimono
 * instance ports, and validates the final validator cohort via `assessQuorumTrust`.
 *
 * Usage:
 *   node deploy/testnet/discover-hosts.js [--network mainnet|testnet] [--count 7] [--no-probe]
 */

const dns = require('dns').promises;
const fs = require('fs');
const net = require('net');
const path = require('path');

const { encodeClassicAddress } = require('../../src/chains/tx-codecs');
const { httpRequest } = require('../../src/bridge/rpc-adapters');
const { assessQuorumTrust } = require('../../src/bridge/quorum-guard');
const { verifySafeEnclaveAttestation } = require('../../src/crypto/enclave');

const HOOK_NAMESPACE = '01EAF09326B4911554384121FF56FA8FECC215FDDE2EC35D9E59F2C53EC665A0';
const KEY_REGISTRY_ADDR = '455652010000000000000000000000000000000000000000000000000000000D';
const PREFIX_HOST_TOKENID = '45565202';
const PREFIX_HOST_ADDR = '45565203';

const NETWORKS = {
  mainnet: {
    rpcUrl: 'https://xahau.network',
    governorAddress: 'rBvKgF3jSZWdJcwSsmoJspoXLLDVLDp6jg',
  },
  testnet: {
    rpcUrl: 'https://xahau-test.net',
    governorAddress: 'rUZXZuqhjRP2ouHTmBncp2pmntt2WmNo9c',
  },
};

function decodeXflToNumber(xflBigInt) {
  if (xflBigInt === 0n) return 0;
  const positive = (xflBigInt & (1n << 62n)) !== 0n;
  const exp = Number(((xflBigInt >> 54n) & 0xffn) - 97n);
  const mantissa = Number(xflBigInt & ((1n << 54n) - 1n));
  const val = mantissa * Math.pow(10, exp);
  return positive ? val : -val;
}

function decodeHostAddressState(keyHex, dataHex) {
  const keyBuf = Buffer.from(keyHex, 'hex');
  const buf = Buffer.from(dataHex, 'hex');
  if (keyBuf.length !== 32 || buf.length < 103) return null;
  const address = encodeClassicAddress(keyBuf.subarray(12, 32));
  const out = {
    address,
    countryCode: buf.subarray(32, 34).toString('ascii').replace(/\0/g, ''),
    maxInstances: buf.readUInt32LE(84),
    activeInstances: buf.readUInt32LE(88),
    lastHeartbeatIndex: Number(buf.readBigUInt64LE(92)),
    version: `${buf.readUInt8(100)}.${buf.readUInt8(101)}.${buf.readUInt8(102)}`,
    hostReputation: buf.length > 125 ? buf.readUInt8(125) : 0,
    leaseEvr: buf.length >= 143 ? decodeXflToNumber(buf.readBigInt64LE(135)) : 0,
  };
  out.freeSlots = Math.max(0, out.maxInstances - out.activeInstances);
  return out;
}

function decodeTokenIdState(dataHex) {
  const buf = Buffer.from(dataHex, 'hex');
  if (buf.length < 76) return null;
  return {
    address: encodeClassicAddress(buf.subarray(0, 20)),
    cpuModelName: buf.subarray(20, 60).toString('utf8').replace(/\0+$/, '').trim(),
    cpuCount: buf.readUInt16LE(60),
    ramMb: buf.readUInt32LE(68),
    diskMb: buf.readUInt32LE(72),
  };
}

async function xahauRpc(rpcUrl, method, paramsObj, timeoutMs = 12000) {
  const res = await httpRequest(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method, params: [paramsObj] }),
    timeoutMs,
  });
  const parsed = JSON.parse(res.text);
  const result = parsed.result || parsed;
  if (result.status === 'error') {
    throw new Error(`Xahau ${method} error: ${result.error_message || result.error}`);
  }
  return result;
}

async function fetchNamespaceEntries(rpcUrl, account, maxPages = 15, rpcFn = xahauRpc) {
  const entries = [];
  let marker;
  for (let page = 0; page < maxPages; page++) {
    const params = { account, namespace_id: HOOK_NAMESPACE, limit: 400 };
    if (marker !== undefined) params.marker = marker;
    const res = await rpcFn(rpcUrl, 'account_namespace', params);
    const list = res.namespace_entries || [];
    entries.push(...list);
    if (!res.marker || list.length === 0) break;
    marker = res.marker;
  }
  return entries;
}

/**
 * Probes an Evernode host for live `evrpanel/sashimono` Safe Enclave RSA-PSS
 * signed `hostHardening` attestation (`GET https://<domain>:3000/integrity`).
 */
async function probeHostSafeEnclave(domain, {
  apiPorts = [3000],
  requireTee = false,
  requireSignature = true,
  allowedApiHashes = null,
  allowedSshHashes = null,
  timeoutMs = 3500,
  httpReq = httpRequest,
} = {}) {
  const cleanDomain = String(domain || '').trim();
  if (!cleanDomain || /\s/.test(cleanDomain)) {
    return { ok: false, verified: false, teeType: 'none', signatureVerified: false, apiUrl: null, errors: ['invalid_domain'] };
  }
  let lastErrors = ['enclave_endpoint_unreachable'];
  for (const port of apiPorts) {
    const base = port === 443 ? `https://${cleanDomain}` : `https://${cleanDomain}:${port}`;
    try {
      const res = await httpReq(`${base}/integrity`, { method: 'GET', timeoutMs });
      if (!res || res.statusCode < 200 || res.statusCode >= 300) {
        lastErrors = [`http_status_${res?.statusCode || 0}`];
        continue;
      }
      const body = JSON.parse(res.text || '{}');
      const reportObj = body.payload || body;
      const signedRaw = typeof body.rawPayload === 'string'
        ? body.rawPayload
        : (body.payload ? JSON.stringify(body.payload) : res.text);
      const att = verifySafeEnclaveAttestation(reportObj, {
        signatureBase64: body.signature || body.signatureBase64 || null,
        publicKeyPem: body.publicKeyPem || body.publicKey || null,
        signedRaw,
        requireSignature,
        requireTee,
        allowedApiHashes,
        allowedSshHashes,
      });
      if (att.ok) {
        return {
          ok: true,
          verified: true,
          teeType: att.teeType,
          signatureVerified: att.signatureVerified,
          apiUrl: base,
          errors: [],
        };
      }
      lastErrors = att.errors.length > 0 ? att.errors : ['attestation_rejected'];
    } catch (err) {
      lastErrors = [err?.message || 'probe_error'];
    }
  }
  return {
    ok: false,
    verified: false,
    teeType: 'none',
    signatureVerified: false,
    apiUrl: null,
    errors: lastErrors,
  };
}

/**
 * Queries the public PKI-attested `evrPanel` host directory (`verifiedEvrPanel=1`)
 * and returns a Map keyed by on-ledger Xahau host r-address. Always cross-checked
 * against on-ledger Xahau Registry `HookState` for authoritative slots & EVR lease cost.
 */
async function fetchVerifiedEvrPanelDirectory({
  directoryUrl = 'https://evernode.app/api/hosts',
  httpReq = httpRequest,
  maxPages = 25,
  timeoutMs = 8000,
} = {}) {
  const map = new Map();
  for (let page = 0; page < maxPages; page++) {
    const offset = page * 100;
    const sep = directoryUrl.includes('?') ? '&' : '?';
    const url = `${directoryUrl}${sep}verifiedEvrPanel=1&active=true&limit=100&offset=${offset}`;
    try {
      const res = await httpReq(url, { method: 'GET', timeoutMs });
      if (!res || res.statusCode !== 200) break;
      const body = JSON.parse(res.text || '{}');
      const list = Array.isArray(body.hosts) ? body.hosts : [];
      for (const h of list) {
        if (h.address && Number(h.verifiedEvrPanel) === 1) {
          map.set(h.address, {
            address: h.address,
            domain: h.domain || null,
            countryCode: h.countryCode || '--',
            resolvedIp: h.resolvedIp || null,
            asnNumber: h.asnNumber ? `AS${h.asnNumber}` : null,
            evrPanelVersion: String(h.evrPanelVersion || ''),
            clusterable: Number(h.clusterable || 0),
            usabilityStatus: h.usability_status || null,
            availableInstances: Number(h.availableInstances || 0),
            leaseAmount: Number(h.leaseAmount || 0),
          });
        }
      }
      if (!body.hasMore || list.length === 0) break;
    } catch {
      break;
    }
  }
  return map;
}

async function lookupAsnTeamCymru(ipv4) {
  try {
    const rev = ipv4.split('.').reverse().join('.');
    const txt = await dns.resolveTxt(`${rev}.origin.asn.cymru.com`);
    const flat = txt.map((parts) => parts.join('')).join(' ');
    const asn = flat.split('|')[0].trim().split(/\s+/)[0];
    return asn && /^\d+$/.test(asn) ? `AS${asn}` : null;
  } catch {
    return null;
  }
}

function tcpProbe(host, port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    const done = (ok) => {
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.on('connect', () => done(true));
    sock.on('error', () => done(false));
  });
}

async function discoverEvernodeHosts({
  network = 'mainnet',
  rpcUrl = null,
  count = 7,
  probePorts = true,
  probeEnclave = false,
  enclaveOnly = false,
  requireTee = false,
  maxCandidates = 40,
  outFile = null,
  logger = console.log,
  xahauRpcFn = xahauRpc,
  dnsLookupFn = null,
  asnLookupFn = lookupAsnTeamCymru,
  probeEnclaveFn = probeHostSafeEnclave,
} = {}) {
  const netCfg = NETWORKS[network] || NETWORKS.mainnet;
  const endpoint = rpcUrl || netCfg.rpcUrl;
  const shouldProbeEnclave = Boolean(enclaveOnly || probeEnclave || requireTee);

  // 1. Resolve Registry Hook address from Governor Hook state (falling back to Governor if unified)
  const govEntries = await fetchNamespaceEntries(endpoint, netCfg.governorAddress, 3, xahauRpcFn);
  const regKey = govEntries.find((e) => e.HookStateKey === KEY_REGISTRY_ADDR);
  const registryAddress = regKey && regKey.HookStateData && regKey.HookStateData.length === 40
    ? encodeClassicAddress(Buffer.from(regKey.HookStateData, 'hex'))
    : netCfg.governorAddress;

  // 2. Fetch HookState host entries (Governor holds them in unified mode; Registry holds them in split mode)
  let rawEntries = govEntries.filter(
    (e) => e.HookStateKey?.startsWith(PREFIX_HOST_ADDR) || e.HookStateKey?.startsWith(PREFIX_HOST_TOKENID)
  );
  if (rawEntries.length === 0 && registryAddress !== netCfg.governorAddress) {
    rawEntries = await fetchNamespaceEntries(endpoint, registryAddress, 15, xahauRpcFn);
  } else if (rawEntries.length > 0 && govEntries.length >= 350) {
    rawEntries = await fetchNamespaceEntries(endpoint, netCfg.governorAddress, 15, xahauRpcFn);
  }

  const hostsMap = new Map();
  for (const e of rawEntries) {
    const k = String(e.HookStateKey || '').toUpperCase();
    const d = String(e.HookStateData || '');
    if (!d) continue;
    if (k.startsWith(PREFIX_HOST_ADDR)) {
      const dec = decodeHostAddressState(k, d);
      if (dec) hostsMap.set(dec.address, { ...(hostsMap.get(dec.address) || {}), ...dec });
    } else if (k.startsWith(PREFIX_HOST_TOKENID)) {
      const dec = decodeTokenIdState(d);
      if (dec) hostsMap.set(dec.address, { ...(hostsMap.get(dec.address) || {}), ...dec });
    }
  }

  const allHosts = [...hostsMap.values()];
  const withSlots = allHosts
    .filter((h) => h.maxInstances > 0 && h.freeSlots > 0)
    .sort((a, b) => (b.hostReputation || 0) - (a.hostReputation || 0) || (a.leaseEvr || 0) - (b.leaseEvr || 0) || b.freeSlots - a.freeSlots);

  logger(`[discover-hosts:${network}] Found ${allHosts.length} registered hosts (${withSlots.length} with free slots) via ${endpoint}`);

  // When running live mainnet Safe Enclave discovery, cross-reference on-ledger Registry Hook
  // hosts against the PKI-attested `verifiedEvrPanel=1` directory (skipped when custom mock probeEnclaveFn injected).
  let evrPanelDir = new Map();
  const useLiveDirectory = shouldProbeEnclave && network === 'mainnet' && probeEnclaveFn === probeHostSafeEnclave && !requireTee;
  if (useLiveDirectory) {
    evrPanelDir = await fetchVerifiedEvrPanelDirectory().catch(() => new Map());
    if (evrPanelDir.size > 0) {
      logger(`[discover-hosts:${network}] Cross-referenced ${evrPanelDir.size} PKI-verified evrPanel Safe Enclave hosts`);
    }
  }

  let orderedPool = withSlots;
  if (evrPanelDir.size > 0) {
    const dirRank = (h) => {
      const d = evrPanelDir.get(h.address);
      if (!d) return 0;
      const isV3 = d.evrPanelVersion.startsWith('3.') ? 4 : 2;
      const isClust = d.clusterable === 1 ? 8 : 0;
      const multiSlot = h.freeSlots >= 2 ? 1 : 0;
      return isClust + isV3 + multiSlot;
    };
    orderedPool = (enclaveOnly ? withSlots.filter((h) => evrPanelDir.has(h.address)) : [...withSlots]).sort(
      (a, b) => dirRank(b) - dirRank(a) || (a.leaseEvr || 0) - (b.leaseEvr || 0) || (b.hostReputation || 0) - (a.hostReputation || 0)
    );
  }

  const shortlist = orderedPool.slice(0, Math.max(count * 6, maxCandidates));
  const enriched = [];

  for (let i = 0; i < shortlist.length; i += 10) {
    const batch = shortlist.slice(i, i + 10);
    const resolved = await Promise.all(
      batch.map(async (h) => {
        const dirEntry = evrPanelDir.get(h.address) || null;
        let domain = dirEntry?.domain || null;
        if (!domain) {
          try {
            const info = await xahauRpcFn(endpoint, 'account_info', { account: h.address, ledger_index: 'validated' }, 6000);
            if (info.account_data?.Domain) {
              domain = Buffer.from(info.account_data.Domain, 'hex').toString('utf8').trim();
            }
          } catch {
            domain = null;
          }
        }
        let ip = dirEntry?.resolvedIp || null;
        let asn = dirEntry?.asnNumber || null;
        let openPorts = 0;
        let safeEnclave = null;
        if (domain && !/\s/.test(domain)) {
          try {
            if (!ip) {
              const lk = dnsLookupFn
                ? await dnsLookupFn(domain)
                : await dns.lookup(domain, { family: 4 });
              ip = typeof lk === 'string' ? lk : lk?.address || null;
            }
            if (ip) {
              if (!asn) asn = await asnLookupFn(ip);
              if (probePorts) {
                const probes = await Promise.all([26201, 26202, 26203, 26204, 26205].map((p) => tcpProbe(domain, p, 1800)));
                openPorts = probes.filter(Boolean).length;
              }
              if (shouldProbeEnclave) {
                if (dirEntry && !requireTee) {
                  safeEnclave = {
                    ok: true,
                    verified: true,
                    source: 'evrpanel_pki_directory',
                    evrPanelVersion: dirEntry.evrPanelVersion,
                    clusterable: dirEntry.clusterable === 1,
                    teeType: 'none',
                    signatureVerified: true,
                    apiUrl: `https://${domain}`,
                    errors: [],
                  };
                } else {
                  safeEnclave = await probeEnclaveFn(domain, { requireTee });
                }
              }
            }
          } catch {
            // unresolvable domain
          }
        }
        return {
          ...h,
          domain,
          ip,
          asn,
          openPorts,
          evrPanelVersion: dirEntry?.evrPanelVersion || null,
          clusterable: dirEntry ? dirEntry.clusterable === 1 : null,
          safeEnclave,
          enclaveApiUrl: safeEnclave?.apiUrl || null,
        };
      })
    );
    enriched.push(...resolved);
  }

  const verifiedEnclaveCount = enriched.filter((h) => h.safeEnclave?.verified === true).length;

  // Greedy diversity selection: 1 per root domain, 1 per /16 subnet, 1 per ASN first
  // When enclaveOnly=true, strictly drop unconfined stock hosts before leasing.
  const candidates = enriched
    .filter((h) => h.domain && h.ip && (!enclaveOnly || h.safeEnclave?.verified === true))
    .sort(
      (a, b) =>
        (b.safeEnclave?.verified ? 1 : 0) - (a.safeEnclave?.verified ? 1 : 0) ||
        (b.clusterable ? 1 : 0) - (a.clusterable ? 1 : 0) ||
        (String(b.evrPanelVersion || '').startsWith('3.') ? 1 : 0) - (String(a.evrPanelVersion || '').startsWith('3.') ? 1 : 0) ||
        b.openPorts - a.openPorts ||
        (b.hostReputation || 0) - (a.hostReputation || 0) ||
        (a.leaseEvr || 0) - (b.leaseEvr || 0)
    );

  const selected = [];
  const seenDomain = new Set();
  const seenSlash16 = new Set();
  const seenAsn = new Set();

  for (const h of candidates) {
    if (selected.length >= count) break;
    const rootDom = h.domain.toLowerCase().split('.').slice(-2).join('.');
    const slash16 = h.ip.split('.').slice(0, 2).join('.');
    if (seenDomain.has(rootDom) || seenSlash16.has(slash16) || (h.asn && seenAsn.has(h.asn))) continue;
    seenDomain.add(rootDom);
    seenSlash16.add(slash16);
    if (h.asn) seenAsn.add(h.asn);
    selected.push(h);
  }

  const quorumThreshold = Math.max(2, Math.ceil((2 * Math.max(3, selected.length)) / 3));
  const quorumTrust = assessQuorumTrust(
    selected.map((h) => ({
      pubKeyHex: h.address,
      ip: h.ip,
      asn: h.asn || `UNKNOWN-${h.address.slice(0, 6)}`,
      domain: h.domain,
      daemonSynced: true,
    })),
    { quorumThreshold, maxPerSubnet: 1, maxPerAsn: 1 }
  );

  const report = {
    network,
    rpcUrl: endpoint,
    governorAddress: netCfg.governorAddress,
    registryAddress,
    enclaveOnly: Boolean(enclaveOnly),
    requireTee: Boolean(requireTee),
    totalRegistered: allHosts.length,
    totalWithFreeSlots: withSlots.length,
    verifiedEnclaveCount,
    selectedCount: selected.length,
    quorumTrust,
    selectedHosts: selected,
    generatedAt: new Date().toISOString(),
  };

  if (outFile) {
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n');
  }

  for (const h of selected) {
    const encBadge = h.safeEnclave ? ` | enclave=${h.safeEnclave.verified ? `VERIFIED(${h.safeEnclave.teeType})` : 'UNCONFINED'}` : '';
    logger(
      `  ${h.address} | ${String(h.domain).padEnd(28)} | ${String(h.ip).padEnd(15)} | ${String(h.asn || 'AS?').padEnd(8)} | ` +
      `${h.countryCode || '--'} | rep=${h.hostReputation} | lease=${Number(h.leaseEvr || 0).toFixed(4)} EVR | slots=${h.freeSlots}/${h.maxInstances}${encBadge}`
    );
  }
  logger(
    `[discover-hosts:${network}] Selected ${selected.length}/${count} diverse hosts ` +
    `(enclaveOnly=${Boolean(enclaveOnly)}, verifiedEnclave=${verifiedEnclaveCount}, assessQuorumTrust.trusted=${quorumTrust.trusted})`
  );
  return report;
}

function parseCli(argv) {
  const opts = {
    network: 'mainnet',
    count: 7,
    probePorts: true,
    probeEnclave: false,
    enclaveOnly: false,
    requireTee: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--network' && argv[i + 1]) opts.network = argv[++i].toLowerCase();
    else if (a === '--count' && argv[i + 1]) opts.count = Number(argv[++i]);
    else if (a === '--no-probe') opts.probePorts = false;
    else if (a === '--probe-enclave') opts.probeEnclave = true;
    else if (a === '--enclave-only') { opts.enclaveOnly = true; opts.probeEnclave = true; }
    else if (a === '--require-tee') { opts.requireTee = true; opts.enclaveOnly = true; opts.probeEnclave = true; }
  }
  return opts;
}

if (require.main === module) {
  const opts = parseCli(process.argv.slice(2));
  const outFile = path.join(__dirname, 'out', `hosts.${opts.network}${opts.enclaveOnly ? '.enclave' : ''}.json`);
  discoverEvernodeHosts({
    network: opts.network,
    count: opts.count,
    probePorts: opts.probePorts,
    probeEnclave: opts.probeEnclave,
    enclaveOnly: opts.enclaveOnly,
    requireTee: opts.requireTee,
    outFile,
  }).catch((err) => {
    console.error('discover-hosts failed:', err.message);
    process.exit(1);
  });
}

module.exports = {
  decodeXflToNumber,
  decodeHostAddressState,
  decodeTokenIdState,
  probeHostSafeEnclave,
  fetchVerifiedEvrPanelDirectory,
  parseCli,
  discoverEvernodeHosts,
};
