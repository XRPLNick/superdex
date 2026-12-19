'use strict';

const net = require('net');

/**
 * Normalizes an IP address into its Sybil-resistance subnet prefix:
 * - IPv4 (including IPv4-mapped IPv6 `::ffff:a.b.c.d` or `::ffff:XXXX:YYYY`) -> `v4:a.b/16`
 * - IPv6 -> expanded `v6:g0:g1:g2/48`
 */
function extractSubnetPrefix(rawIp) {
  if (typeof rawIp !== 'string' || !rawIp.trim()) return null;
  let ip = rawIp.trim().toLowerCase();
  // Strip IPv6 zone index if present
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);

  // Check IPv4-mapped IPv6 dotted-quad form: ::ffff:203.0.113.5
  const mappedQuad = ip.match(/^(?:0*:){0,5}ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mappedQuad && net.isIPv4(mappedQuad[1])) {
    const [a, b] = mappedQuad[1].split('.');
    return `v4:${Number(a)}.${Number(b)}/16`;
  }

  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.');
    return `v4:${Number(a)}.${Number(b)}/16`;
  }

  if (net.isIPv6(ip)) {
    const expanded = expandIpv6(ip);
    // Check IPv4-mapped IPv6 hex form: 0000:0000:0000:0000:0000:ffff:XXYY:ZZWW
    if (
      expanded[0] === '0000' && expanded[1] === '0000' &&
      expanded[2] === '0000' && expanded[3] === '0000' &&
      expanded[4] === '0000' && expanded[5] === 'ffff'
    ) {
      const hi = parseInt(expanded[6], 16);
      const a = (hi >>> 8) & 0xff;
      const b = hi & 0xff;
      return `v4:${a}.${b}/16`;
    }
    return `v6:${expanded[0]}:${expanded[1]}:${expanded[2]}/48`;
  }

  return null;
}

function expandIpv6(ip) {
  const halves = ip.split('::');
  if (halves.length > 2) throw new Error(`Invalid IPv6: ${ip}`);
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  const full = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  return full.slice(0, 8).map((g) => g.padStart(4, '0'));
}

function extractRegistrableDomain(domain) {
  if (typeof domain !== 'string' || !domain.trim()) return null;
  const parts = domain.trim().toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (parts.length < 2) return parts[0] || null;
  return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
}

/**
 * Hardened quorum trust assessment (Fixes Sovereign Mesh / Everlink Sybil gaps):
 * 1. Stages unsynced Nomad replacement hosts as non-voting `learners` until `daemonSynced === true`.
 * 2. Enforces IPv4 /16 + IPv6 /48 subnet diversity (including ::ffff: IPv4-mapped IPv6 normalization).
 * 3. Enforces BGP ASN diversity so one cloud/ISP cannot reach signing threshold.
 * 4. Enforces registrable domain diversity.
 */
function assessQuorumTrust(peers, {
  quorumThreshold = 7,
  maxPerSubnet = 2,
  maxPerAsn = 2,
  maxPerDomain = 2,
} = {}) {
  const activeSigners = [];
  const learners = [];
  const violations = [];

  for (const peer of peers || []) {
    if (peer.daemonSynced !== true) {
      learners.push({ ...peer, role: 'learner' });
    } else {
      activeSigners.push({ ...peer, role: 'signer' });
    }
  }

  if (activeSigners.length < quorumThreshold) {
    violations.push({
      code: 'insufficient_synced_signers',
      detail: `Only ${activeSigners.length} synced signers; need >= ${quorumThreshold}`,
    });
  }

  const subnets = {};
  const asns = {};
  const domains = {};

  for (const s of activeSigners) {
    const subnet = extractSubnetPrefix(s.ip);
    if (!subnet) {
      violations.push({ code: 'invalid_ip', peer: s.pubKeyHex, detail: `Unparseable IP: ${s.ip}` });
    } else {
      subnets[subnet] = (subnets[subnet] || 0) + 1;
    }

    if (s.asn !== undefined && s.asn !== null && s.asn !== '') {
      const asnKey = String(s.asn).toUpperCase().replace(/^AS/, 'AS');
      const normAsn = asnKey.startsWith('AS') ? asnKey : `AS${asnKey}`;
      asns[normAsn] = (asns[normAsn] || 0) + 1;
    }

    if (s.domain) {
      const regDom = extractRegistrableDomain(s.domain);
      if (regDom) domains[regDom] = (domains[regDom] || 0) + 1;
    }
  }

  const effectiveSubnetCap = Math.min(maxPerSubnet, Math.max(1, quorumThreshold - 1));
  const effectiveAsnCap = Math.min(maxPerAsn, Math.max(1, quorumThreshold - 1));
  const effectiveDomainCap = Math.min(maxPerDomain, Math.max(1, quorumThreshold - 1));

  for (const [subnet, count] of Object.entries(subnets)) {
    if (count > effectiveSubnetCap) {
      violations.push({
        code: 'subnet_concentration',
        subnet,
        count,
        maxAllowed: effectiveSubnetCap,
      });
    }
  }

  for (const [asn, count] of Object.entries(asns)) {
    if (count > effectiveAsnCap) {
      violations.push({
        code: 'asn_concentration',
        asn,
        count,
        maxAllowed: effectiveAsnCap,
      });
    }
  }

  for (const [domain, count] of Object.entries(domains)) {
    if (count > effectiveDomainCap) {
      violations.push({
        code: 'domain_concentration',
        domain,
        count,
        maxAllowed: effectiveDomainCap,
      });
    }
  }

  return {
    trusted: violations.length === 0,
    activeSigners,
    learners,
    violations,
    stats: { subnets, asns, domains },
  };
}

module.exports = {
  extractSubnetPrefix,
  extractRegistrableDomain,
  assessQuorumTrust,
};
