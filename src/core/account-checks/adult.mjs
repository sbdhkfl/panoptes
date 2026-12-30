import { registered, notRegistered, unknown, blocked } from '../account-kit.mjs';

/**
 * Adult-site account-existence checks (public signup validators only).
 */
export const ADULT_SITES = [
  {
    key: 'pornhub', service: 'Pornhub', domain: 'pornhub.com', url: 'https://www.pornhub.com/', category: 'adult', confidence: 0.8,
    check: async (email, s) => {
      const [local, domain] = email.split('@');
      if (!local || !domain) return unknown('not a valid email address');
      if (local.includes('+')) return unknown('address is already sub-addressed — Pornhub cannot be probed without mailing its owner');
      // Pornhub drops a "+tag" and answers for the base address without sending any mail.
      const landing = await s.get('https://www.pornhub.com/', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const token = landing.body.match(/create_account_check\?token=([A-Za-z0-9_.\-]+)/)?.[1];
      if (!token) { const bl = blocked(landing, 'Pornhub'); return bl || unknown('Pornhub did not expose a signup token'); }
      const r = await s.postForm(`https://www.pornhub.com/api/v1/user/create_account_check?token=${encodeURIComponent(token)}`, {
        check_what: 'email', email: `${local}+phck@${domain}`,
      }, { headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', origin: 'https://www.pornhub.com', referer: 'https://www.pornhub.com/' } });
      const bl = blocked(r, 'Pornhub');
      if (bl) return bl;
      const b = r.json || {};
      const err = String(b.error_message || '');
      if (b.email === 'create_account_passed') return notRegistered('Pornhub reports this email is available');
      if (/has been taken/i.test(err)) return registered('Pornhub reports this email is already used by an account');
      if (/delivery issues|is not allowed|invalid or cannot be used/i.test(err)) return unknown(`Pornhub cannot validate this address (${err})`);
      return unknown(`Pornhub returned an unexpected verdict (HTTP ${r.status})`);
    },
  },
  {
    key: 'xvideos', service: 'XVideos', domain: 'xvideos.com', url: 'https://www.xvideos.com/', category: 'adult', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.get(`https://www.xvideos.com/account/checkemail?email=${encodeURIComponent(email)}`, {
        headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', referer: 'https://www.xvideos.com/' },
      });
      const bl = blocked(r, 'XVideos');
      if (bl) return bl;
      const b = r.json;
      if (b?.result === true) return notRegistered('XVideos reports this email is available');
      if (b?.result === false) {
        if (/already in use/i.test(b.message || '')) return registered('XVideos reports this email is already in use by an account');
        return unknown(`XVideos: ${b.message || 'email rejected'}`);
      }
      return unknown(`XVideos returned an unexpected verdict (HTTP ${r.status})`);
    },
  },
  {
    key: 'xnxx', service: 'XNXX', domain: 'xnxx.com', url: 'https://www.xnxx.com/', category: 'adult', confidence: 0.85,
    check: async (email, s) => {
      await s.get('https://www.xnxx.com/', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const r = await s.get(`https://www.xnxx.com/account/checkemail?email=${encodeURIComponent(email)}`, {
        headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', referer: 'https://www.xnxx.com/' },
      });
      const bl = blocked(r, 'XNXX');
      if (bl) return bl;
      const b = r.json;
      if (b?.result === true) return notRegistered('XNXX reports this email is available');
      if (b?.result === false && /already in use/i.test(b.message || '')) return registered('XNXX reports this email is already in use by an account');
      if (b?.code === 2) return unknown('XNXX rate-limited the check');
      return unknown(`XNXX returned an unexpected verdict (HTTP ${r.status})`);
    },
  },
  {
    key: 'redtube', service: 'RedTube', domain: 'redtube.com', url: 'https://www.redtube.com/', category: 'adult', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://www.redtube.com/register', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const token = page.body.match(/<input[^>]*id="token"[^>]*value="([^"]+)"/)?.[1] || page.body.match(/<input[^>]*value="([^"]+)"[^>]*id="token"/)?.[1]
        || page.body.match(/\btoken\s*=\s*["']([A-Za-z0-9_.\-]{16,})["']/)?.[1]
        || page.body.match(/\btoken\s*=\s*([A-Za-z0-9_.\-]{16,})[,;\s]/)?.[1];
      if (!token) { const bl = blocked(page, 'RedTube'); return bl || unknown('RedTube did not expose a signup token'); }
      const q = new URLSearchParams({ token });
      const r = await s.postForm(`https://www.redtube.com/user/create_account_check?${q.toString()}`, {
        token, redirect: '', check_what: 'email', email,
      }, {
        headers: {
          accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', origin: 'https://www.redtube.com',
          referer: 'https://www.redtube.com/register', 'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
        },
      });
      const bl = blocked(r, 'RedTube');
      if (bl) return bl;
      if (/Email has been taken/i.test(r.body)) return registered('RedTube reports this email is already taken');
      if (r.json?.email === 'create_account_passed' || /create_account_passed/.test(r.body)) return notRegistered('RedTube reports this email is available');
      if (/create_account_failed|invalid/i.test(r.body) && !/taken/i.test(r.body)) return unknown('RedTube rejected the address format');
      return unknown(`RedTube returned HTTP ${r.status} without a clear verdict`);
    },
  },
  {
    key: 'fapfolder', service: 'FapFolder', domain: 'fapfolder.club', url: 'https://fapfolder.club/', category: 'adult', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://fapfolder.club/includes/ajax/core/signup.php', {
        username: 'l0v3_d0n0t_3xist', email, email2: email, password: '1', field1: '', privacy_agree: 'on',
      }, {
        headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', origin: 'https://fapfolder.club', referer: 'https://fapfolder.club/signup' },
      });
      const bl = blocked(r, 'FapFolder');
      if (bl) return bl;
      const msg = String(r.json?.message || r.body || '');
      if (/belongs to an existing account/i.test(msg)) return registered('FapFolder reports this email belongs to an existing account');
      if (/password must be at least/i.test(msg)) return notRegistered('FapFolder reports this email is available');
      return unknown('unexpected response from FapFolder');
    },
  },
  {
    key: 'faproulette', service: 'FapRoulette', domain: 'faproulette.co', url: 'https://faproulette.co/', category: 'adult', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postForm('https://faproulette.co/api/userCheckEmail', { email, timeoutID: 1 }, { headers: { accept: 'application/json, text/javascript, */*; q=0.01', origin: 'https://faproulette.co', referer: 'https://faproulette.co/', 'x-requested-with': 'XMLHttpRequest' } });
      const bl = blocked(r, 'FapRoulette');
      if (bl) return bl;
      if (r.json?.success === 1) return notRegistered('FapRoulette reports this email is available');
      if (/already in use/i.test(String(r.json?.error || ''))) return registered('FapRoulette reports this email is already in use');
      if (/different provider/i.test(String(r.json?.error || ''))) return unknown('FapRoulette does not accept addresses at this mail provider');
      return unknown('unexpected response from FapRoulette');
    },
  },
  {
    key: 'superporn', service: 'SuperPorn', domain: 'superporn.com', url: 'https://www.superporn.com/', category: 'adult', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postForm('https://api.superporn.com/signup/check-email', { lang: 'en_US', email }, { headers: { accept: 'application/json, text/javascript, */*; q=0.01', origin: 'https://www.superporn.com', referer: 'https://www.superporn.com/signup' } });
      const bl = blocked(r, 'SuperPorn');
      if (bl) return bl;
      const b = r.json || {};
      if (b.error === true && /email is in use/i.test(b.message || '')) return registered('SuperPorn reports this email is in use');
      if (b.error === false && b.result === 'ok') return notRegistered('SuperPorn reports this email is available');
      return unknown('unexpected response from SuperPorn');
    },
  },
  {
    key: 'thegay', service: 'TheGay', domain: 'thegay.com', url: 'https://thegay.com/', category: 'adult', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postForm('https://thegay.com/api/signup.php', { act: 'signup', usr: '', eml: email, pwd: '' }, { headers: { accept: 'application/json, text/javascript, */*; q=0.01', origin: 'https://thegay.com', 'x-requested-with': 'XMLHttpRequest' } });
      const bl = blocked(r, 'TheGay');
      if (bl) return bl;
      const codes = new Set((r.json?.errors || []).map((e) => e.code));
      if (codes.has('eml_occupied')) return registered('TheGay reports this email is already occupied');
      if (codes.has('pwd_required') && ![...codes].some((c) => String(c).startsWith('eml'))) return notRegistered('TheGay reports this email is available');
      return unknown('unexpected response from TheGay');
    },
  },
];
