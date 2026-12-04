import type { PcapRef } from './types';

const COMMUNITY_ID_RE = /^1:[A-Za-z0-9+/]{27}=$/;
const MAX_RANGE_SECS = 7 * 24 * 3600;

export function isValidCommunityId(id: string): boolean {
  return COMMUNITY_ID_RE.test(id);
}

/**
 * Validates the configured Arkime viewer base URL: must be http(s) with no
 * embedded credentials, query string, or fragment (matches `crates/phantom-arkime`).
 */
export function normalizeArkimeBaseUrl(rawUrl?: string): string | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.search || parsed.hash) return null;
    const href = parsed.toString();
    return href.endsWith('/') ? href : `${href}/`;
  } catch {
    return null;
  }
}

/**
 * Builds the Arkime session viewer URL for a stored `pcap_refs` row:
 * `<base>/sessions?expression=communityId%20%3D%3D%20%22<id>%22&startTime=<epoch>&stopTime=<epoch>`
 *
 * Matches `crates/phantom-arkime/src/lib.rs` (`session_link`) and `docs/sensors/arkime.md`.
 * Returns `null` if the base URL, Community ID, or time window is invalid.
 */
export function buildArkimeSessionUrl(
  baseUrl: string | undefined,
  pcap: PcapRef | null | undefined,
): string | null {
  if (!pcap) return null;
  const normalizedBase = normalizeArkimeBaseUrl(baseUrl);
  if (!normalizedBase) return null;
  if (!isValidCommunityId(pcap.communityId)) return null;

  const startMs = Date.parse(pcap.startTime);
  const endMs = Date.parse(pcap.endTime);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) return null;

  const startEpoch = Math.floor(startMs / 1000);
  const stopEpoch = Math.ceil(endMs / 1000);
  if (stopEpoch - startEpoch > MAX_RANGE_SECS) return null;

  const expression = `communityId == "${pcap.communityId}"`;
  return `${normalizedBase}sessions?expression=${encodeURIComponent(expression)}&startTime=${startEpoch}&stopTime=${stopEpoch}`;
}
