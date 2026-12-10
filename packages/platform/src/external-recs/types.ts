import type {
  AudienceCeiling,
  City,
  Clock,
  ComplianceMode,
  ExternalRecDomain,
  ExternalRecKind,
  ExternalRecProviderId,
  ExternalRecommendation,
  RawExternalCandidate,
  SanitizedExternalQuery,
} from "@thenetwork/core";

export type ExternalRecFetchFn = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface ExternalRecFetchContext {
  readonly clock: Clock;
  readonly fetchImpl?: ExternalRecFetchFn;
  readonly allowLiveNetwork: boolean;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly userAgent: string;
  readonly env: Record<string, string | undefined>;
}

export interface ExternalRecProviderResult {
  readonly ok: boolean;
  readonly provider: ExternalRecProviderId;
  readonly candidates: readonly RawExternalCandidate[];
  readonly status: number;
  readonly retryAfterHeader?: string | null;
  readonly rateLimitRemaining?: number;
  readonly rateLimitLimit?: number;
  readonly captchaOrBlockDetected?: boolean;
  readonly errorReason?: string;
}

export interface ExternalRecProviderPacing {
  readonly complianceMode: ComplianceMode;
  readonly cacheTtlMs: number;
  readonly staleWhileRevalidateMs: number;
  readonly providerLimitPerHour: number;
  readonly cityLimitPerHour: number;
  readonly burst: number;
  readonly maxConcurrency: number;
  readonly maxResponseBytes: number;
  readonly timeoutMs: number;
}

export interface ExternalRecProvider {
  readonly id: ExternalRecProviderId;
  readonly supportedDomains: readonly ExternalRecDomain[];
  readonly supportedKinds: readonly ExternalRecKind[];
  readonly allowsMinors: boolean;
  readonly pacing: ExternalRecProviderPacing;
  isConfigured(env: Record<string, string | undefined>): boolean;
  fetchCandidates(
    query: SanitizedExternalQuery,
    ctx: ExternalRecFetchContext,
  ): Promise<ExternalRecProviderResult>;
}

export interface ExternalRecQueryOptions {
  readonly appId: "ntwrk" | "slop" | "peon" | "friends";
  readonly city: City;
  readonly domain: ExternalRecDomain;
  readonly kind: ExternalRecKind;
  readonly memberAge: number;
  readonly candidateTags: readonly string[];
  readonly category?: string;
  readonly limit?: number;
  readonly memberName?: string;
  readonly memberPhone?: string;
  readonly memberEmail?: string;
  readonly memberNeighborhood?: string;
  readonly privateFacts?: readonly string[];
  readonly excludedEmployers?: readonly string[];
  readonly redLines?: {
    readonly strictSober?: boolean;
    readonly nonDrinker?: boolean;
    readonly lowWalking?: boolean;
    readonly lowNoise?: boolean;
    readonly daytimeOnly?: boolean;
  };
  readonly maxBudgetCents?: number;
  readonly maxTravelMinutes?: number;
  readonly requestedWindow?: {
    readonly startMs: number;
    readonly endMs: number;
  };
  readonly freeSlots?: readonly {
    readonly weekday: number;
    readonly startHour: number;
    readonly endHour: number;
  }[];
  readonly allowStaleOnError?: boolean;
  readonly hitlSyndicatedApproved?: boolean;
}

export interface CompositeExternalRecResult {
  readonly ok: boolean;
  readonly items: readonly ExternalRecommendation[];
  readonly cacheHit: boolean;
  readonly staleServed: boolean;
  readonly providersCalled: readonly ExternalRecProviderId[];
  readonly rejectedCount: number;
  readonly blockedReason?: string;
}

export type DbAudienceCeiling = "all_ages" | "adult_18" | "adult_21";

export function toDbAudienceCeiling(a: AudienceCeiling): DbAudienceCeiling {
  if (a === "AudienceAllAges") return "all_ages";
  if (a === "AudienceAdult21") return "adult_21";
  return "adult_18";
}

export function fromDbAudienceCeiling(a: DbAudienceCeiling): AudienceCeiling {
  if (a === "all_ages") return "AudienceAllAges";
  if (a === "adult_21") return "AudienceAdult21";
  return "AudienceAdult18";
}

const CHALLENGE_MARKERS =
  /\b(?:captcha|hcaptcha|recaptcha|cf-challenge|cloudflare\s+turnstile|please\s+enable\s+js|bot\s+detection|verify\s+you\s+are\s+human|unusual\s+traffic|access\s+denied)\b/i;

const JSON_DOCUMENT_START = /^[\s\uFEFF]*[{[]/;
const LISTING_IDENTITY_KEYS = new Set([
  "event_id",
  "event_name",
  "job_id",
  "posting_id",
  "listing_id",
  "start_time",
  "start_at",
  "starts_at",
  "published_at",
  "hostedUrl",
  "applyUrl",
  "absolute_url",
  "jobUrl",
  "objectID",
]);
const LISTING_PROSE_KEYS = new Set([
  "title",
  "name",
  "event_name",
  "description",
  "summary",
  "snippet",
  "text",
  "body",
  "comment_text",
  "story_text",
  "content",
  "headline",
  "subtitle",
  "location",
  "venue",
  "address",
  "categories",
  "tags",
]);

function isListingRowObject(obj: Record<string, unknown>): boolean {
  if ("error" in obj || "errors" in obj) return false;
  for (const [key, val] of Object.entries(obj)) {
    if (LISTING_IDENTITY_KEYS.has(key) && (typeof val === "string" || typeof val === "number")) {
      return true;
    }
  }
  return false;
}

function isExemptProseValue(value: unknown): boolean {
  if (typeof value === "string") return true;
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function jsonContainsChallengeOutsideListings(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value == null) continue;
    if (typeof value === "string") {
      if (CHALLENGE_MARKERS.test(value.slice(0, 4096))) return true;
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) stack.push(item);
      continue;
    }
    if (typeof value === "object") {
      const obj = value as Record<string, unknown>;
      const isListing = isListingRowObject(obj);
      for (const [k, v] of Object.entries(obj)) {
        if (isListing && LISTING_PROSE_KEYS.has(k) && isExemptProseValue(v)) continue;
        stack.push(v);
      }
    }
  }
  return false;
}

export function looksLikeCaptchaOrBlock(status: number, bodySnippet: string): boolean {
  if (status === 403 || status === 429 || status === 451) return true;
  if (status >= 200 && status < 300 && JSON_DOCUMENT_START.test(bodySnippet)) {
    const trimmed = bodySnippet.replace(/^\uFEFF/, "").trim();
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return jsonContainsChallengeOutsideListings(parsed);
    } catch {
      return CHALLENGE_MARKERS.test(bodySnippet.slice(0, 4096));
    }
  }
  return CHALLENGE_MARKERS.test(bodySnippet.slice(0, 4096));
}

export function cleanExternalSnippet(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") return "";
  return raw
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function stripInlineContacts(text: string): string {
  return text
    .replace(/https?:\/\/\S+/gi, "")
    .replace(/\bwww\.\S+/gi, "")
    .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, "")
    .replace(/(?:\+?1[\s().-]?)?\(?\d{3}\)?[\s().-]?\d{3}[\s().-]?\d{4}\b/g, "")
    .replace(/(?:^|\s)@[a-z0-9_]{2,30}\b/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}
