/**
 * Strict Zero-Egress Air-Gap Lock (`security/airGapGuard.ts`).
 *
 * When `strictAirGapMode === true`, `assertOutboundUrlAllowed(url, config)` rejects ANY
 * non-loopback / non-allowlisted-private-LAN URL by throwing `AirGapEgressBlockedError`.
 * Public CIDRs (such as `0.0.0.0/0` or `8.8.8.0/24`) are strictly ignored even if configured.
 */

import type { AirGapConfigSnapshot } from '../common/types.js';

export class AirGapEgressBlockedError extends Error {
  public readonly code = 'AIR_GAP_EGRESS_BLOCKED' as const;
  public readonly blockedUrl: string;
  public readonly host: string;
  public readonly surface: string;

  public constructor(blockedUrl: string, host: string, surface: string, message?: string) {
    super(
      message ??
        `[AIR_GAP_EGRESS_BLOCKED] Strict Air-Gap Lock blocked outbound ${surface} connection to "${host}" (${blockedUrl}). Only loopback and explicitly allowed private LAN subnets are permitted.`,
    );
    this.name = 'AirGapEgressBlockedError';
    this.blockedUrl = blockedUrl;
    this.host = host;
    this.surface = surface;
  }
}

export function parseIpv4ToUint32(rawIp: string): number | null {
  const parts = rawIp.trim().split('.');
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) {
      return null;
    }
    acc = ((acc << 8) | octet) >>> 0;
  }
  return acc;
}

export function isLoopbackIpv4(ipUint32: number): boolean {
  return ((ipUint32 >>> 24) & 0xff) === 127;
}

export function isPrivateRfc1918OrTailscaleIpv4(ipUint32: number): boolean {
  const b0 = (ipUint32 >>> 24) & 0xff;
  const b1 = (ipUint32 >>> 16) & 0xff;
  if (b0 === 10) {
    return true;
  }
  if (b0 === 172 && b1 >= 16 && b1 <= 31) {
    return true;
  }
  if (b0 === 192 && b1 === 168) {
    return true;
  }
  if (b0 === 100 && b1 >= 64 && b1 <= 127) {
    return true;
  }
  return false;
}

export function isLoopbackHostname(rawHostname: string): boolean {
  const host = rawHostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    return false;
  }
  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1') {
    return true;
  }
  const ipv4 = parseIpv4ToUint32(host);
  return ipv4 !== null && isLoopbackIpv4(ipv4);
}

export function isIpv4InAllowedPrivateCidr(rawIp: string, rawCidrOrIp: string): boolean {
  const ipUint = parseIpv4ToUint32(rawIp);
  if (ipUint === null || !isPrivateRfc1918OrTailscaleIpv4(ipUint)) {
    return false;
  }

  const trimmed = (rawCidrOrIp ?? '').trim();
  if (!trimmed) {
    return false;
  }

  const slashIdx = trimmed.indexOf('/');
  const baseIpStr = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx).trim();
  const prefixStr = slashIdx === -1 ? '32' : trimmed.slice(slashIdx + 1).trim();

  const baseUint = parseIpv4ToUint32(baseIpStr);
  if (baseUint === null || !/^\d{1,2}$/.test(prefixStr)) {
    return false;
  }
  const prefixLen = Number.parseInt(prefixStr, 10);
  if (prefixLen < 8 || prefixLen > 32) {
    return false;
  }

  const mask = prefixLen === 32 ? 0xffffffff : (~((1 << (32 - prefixLen)) - 1)) >>> 0;
  const networkBase = (baseUint & mask) >>> 0;
  const networkBroadcast = (networkBase | (~mask >>> 0)) >>> 0;

  if (
    !isPrivateRfc1918OrTailscaleIpv4(networkBase) ||
    !isPrivateRfc1918OrTailscaleIpv4(networkBroadcast)
  ) {
    return false;
  }

  return ((ipUint & mask) >>> 0) === networkBase;
}

export function normalizeAirGapAllowedLanCidrs(raw?: readonly string[] | null): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') {
      continue;
    }
    const trimmed = item.trim();
    if (!trimmed) {
      continue;
    }
    const slashIdx = trimmed.indexOf('/');
    const baseIpStr = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx).trim();
    const prefixStr = slashIdx === -1 ? '32' : trimmed.slice(slashIdx + 1).trim();
    const baseUint = parseIpv4ToUint32(baseIpStr);
    if (baseUint !== null && /^\d{1,2}$/.test(prefixStr)) {
      const prefixLen = Number.parseInt(prefixStr, 10);
      if (prefixLen >= 8 && prefixLen <= 32) {
        const mask = prefixLen === 32 ? 0xffffffff : (~((1 << (32 - prefixLen)) - 1)) >>> 0;
        const netBase = (baseUint & mask) >>> 0;
        const netBcast = (netBase | (~mask >>> 0)) >>> 0;
        const isPrivateRange =
          (isPrivateRfc1918OrTailscaleIpv4(netBase) &&
            isPrivateRfc1918OrTailscaleIpv4(netBcast)) ||
          (isLoopbackIpv4(netBase) && isLoopbackIpv4(netBcast));
        if (isPrivateRange && !seen.has(trimmed)) {
          seen.add(trimmed);
          out.push(trimmed);
        }
      }
    }
  }
  return out;
}

export function assertOutboundUrlAllowed(
  rawUrl: string | URL,
  config: AirGapConfigSnapshot | null | undefined,
  surface = 'outbound_http',
): URL {
  let parsed: URL;
  if (rawUrl instanceof URL) {
    parsed = rawUrl;
  } else {
    try {
      parsed = new URL(String(rawUrl));
    } catch {
      throw new AirGapEgressBlockedError(
        String(rawUrl),
        String(rawUrl),
        surface,
        `[AIR_GAP_EGRESS_BLOCKED] Invalid outbound URL "${String(rawUrl)}" on ${surface}.`,
      );
    }
  }

  if (!config || config.strictAirGapMode !== true) {
    return parsed;
  }

  const host = parsed.hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (isLoopbackHostname(host)) {
    return parsed;
  }

  const allowedCidrs = config.airGapAllowedLanCidrs ?? [];
  for (const cidr of allowedCidrs) {
    if (isIpv4InAllowedPrivateCidr(host, cidr)) {
      return parsed;
    }
  }

  throw new AirGapEgressBlockedError(parsed.toString(), host || parsed.toString(), surface);
}
