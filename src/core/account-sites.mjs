import { SOCIAL_SITES } from './account-checks/social.mjs';
import { ADULT_SITES } from './account-checks/adult.mjs';
import { TECH_SITES } from './account-checks/tech.mjs';
import { MEDIA_SITES } from './account-checks/media.mjs';
import { MISC_SITES } from './account-checks/misc.mjs';
import { runSite } from './account-kit.mjs';

/** Human labels for the site categories used in CLI / workbench / graph output. */
export const ACCOUNT_CATEGORIES = {
  social: 'Social media',
  adult: 'Adult',
  dating: 'Dating',
  gaming: 'Gaming',
  software: 'Software & cloud',
  dev: 'Developer & tech',
  learning: 'Learning',
  music: 'Music',
  media: 'Media & streaming',
  news: 'News',
  sport: 'Sport & fitness',
  shopping: 'Shopping & marketplaces',
  travel: 'Travel',
  productivity: 'Productivity',
  finance: 'Finance',
  other: 'Other',
};

/** Full catalog of email → account existence checks (public signup/login validators only). */
export const ACCOUNT_SITE_DEFS = [
  ...SOCIAL_SITES, ...ADULT_SITES, ...TECH_SITES, ...MEDIA_SITES, ...MISC_SITES,
].map((def) => ({ confidence: 0.8, ...def, categoryLabel: ACCOUNT_CATEGORIES[def.category] || ACCOUNT_CATEGORIES.other }));

export const ACCOUNT_SITE_COUNT = ACCOUNT_SITE_DEFS.length;

/** Run a bounded-concurrency batch and preserve catalog order in the result. */
async function mapPool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

/**
 * Check an email against every public account-existence endpoint in the catalog.
 * Options: only (array of keys), skip (array of keys), timeout, fetchImpl, siteDefs.
 */
export async function checkAccountSites(email, opts = {}) {
  const addr = String(email || '').trim().toLowerCase();
  const defs = Array.isArray(opts.siteDefs) ? opts.siteDefs : ACCOUNT_SITE_DEFS;
  const skip = new Set([...(opts.skip || []), ...(opts.skipSites || [])]);
  const only = Array.isArray(opts.only) ? new Set(opts.only) : (Array.isArray(opts.onlySites) ? new Set(opts.onlySites) : null);
  const selected = defs.filter((d) => !skip.has(d.key) && (!only || only.has(d.key)));
  const timeout = opts.timeout || opts.siteTimeout || 12000;
  const results = await mapPool(selected, opts.concurrency || 16, async (def) => {
    const out = await runSite(def, addr, { timeout, fetchImpl: opts.fetchImpl || null });
    return {
      key: def.key, service: def.service, domain: def.domain, url: def.url,
      category: def.category || 'other', categoryLabel: def.categoryLabel || ACCOUNT_CATEGORIES[def.category] || ACCOUNT_CATEGORIES.other,
      kind: 'account', confidence: out.confidence ?? def.confidence ?? 0.8,
      status: out.status, detail: out.detail || '',
      ...(out.profiles ? { profiles: out.profiles } : {}),
      ...(out.repos ? { repos: out.repos } : {}),
    };
  });
  return results;
}
