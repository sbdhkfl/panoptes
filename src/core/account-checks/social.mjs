import { UA, registered, notRegistered, unknown, blocked, rand } from '../account-kit.mjs';

/**
 * Social-media & community account-existence checks.
 * Every request is a public sign-up / login / recovery validator — no mail is sent.
 */
export const SOCIAL_SITES = [
  {
    key: 'twitter', service: 'Twitter / X', domain: 'x.com', url: 'https://x.com/', category: 'social', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.get(`https://api.twitter.com/i/users/email_available.json?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json, text/plain, */*', referer: 'https://x.com/i/flow/signup' } });
      const b = r.json;
      if (!b) { const bl = blocked(r, 'Twitter/X'); return bl || unknown(`Twitter/X returned HTTP ${r.status} without JSON`); }
      if (b.taken === true) return registered('Twitter/X reports this email is already taken');
      if (b.taken === false) return notRegistered('Twitter/X reports this email is available');
      if (b.valid === false) return unknown(`Twitter/X rejected the lookup: ${b.msg || 'invalid request'}`);
      return unknown('unexpected response from Twitter/X');
    },
  },
  {
    key: 'instagram', service: 'Instagram', domain: 'instagram.com', url: 'https://www.instagram.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const home = await s.get('https://www.instagram.com/accounts/emailsignup/', { headers: { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' } });
      let csrf = s.cookie('csrftoken');
      if (!csrf && home.body) {
        const m = home.body.match(/"csrf_token":"([^"]+)"/) || home.body.match(/csrf_token\\?"\s*:\s*\\?"([^"\\]+)/);
        if (m) csrf = m[1];
      }
      if (!csrf) {
        const li = await s.get('https://www.instagram.com/api/v1/public/landing_info/', { headers: { 'x-ig-app-id': '936619743392459', accept: '*/*' } });
        if (li.json?.csrf_token) csrf = li.json.csrf_token;
      }
      if (!csrf) {
        const bl = blocked(home, 'Instagram');
        return bl || unknown(`Instagram did not hand out a CSRF token (HTTP ${home.status})`);
      }
      const r = await s.postForm('https://www.instagram.com/api/v1/web/accounts/web_create_ajax/attempt/', {
        email, username: `u_${rand(10)}`, first_name: '', opt_into_one_tap: 'false',
      }, {
        headers: {
          accept: '*/*', 'x-csrftoken': csrf, 'x-ig-app-id': '936619743392459', 'x-asbd-id': '129477', 'x-ig-www-claim': '0',
          'x-requested-with': 'XMLHttpRequest', origin: 'https://www.instagram.com', referer: 'https://www.instagram.com/accounts/emailsignup/',
        },
      });
      const bl = r.status === 429 || r.status === 403 ? unknown(`Instagram rate-limited the signup lookup from this connection (HTTP ${r.status}) — retry later or from a residential IP`) : blocked(r, 'Instagram');
      if (bl) return bl;
      const b = r.json;
      if (!b) {
        const legacy = await s.postForm('https://www.instagram.com/accounts/web_create_ajax/attempt/', {
          email, username: `u_${rand(10)}`, first_name: '', opt_into_one_tap: 'false',
        }, { headers: { accept: '*/*', 'x-csrftoken': csrf, 'x-ig-app-id': '936619743392459', 'x-requested-with': 'XMLHttpRequest', origin: 'https://www.instagram.com', referer: 'https://www.instagram.com/accounts/emailsignup/' } });
        if (!legacy.json) return unknown(`Instagram returned HTTP ${legacy.status} without a JSON verdict`);
        return parseInstagram(legacy.json);
      }
      return parseInstagram(b);
    },
  },
  {
    key: 'facebook', service: 'Facebook', domain: 'facebook.com', url: 'https://www.facebook.com/', category: 'social', confidence: 0.85,
    check: async (email, s, opts = {}) => {
      const mod = await import('../browser-assist.mjs');
      return mod.facebookBrowserCheck(email, { timeout: opts.timeout || 12000 });
    },
  },
  {
    key: 'tiktok', service: 'TikTok', domain: 'tiktok.com', url: 'https://www.tiktok.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const warm = await s.get('https://www.tiktok.com/signup/phone-or-email/email', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const csrf = s.cookie('passport_csrf_token_default') || s.cookie('passport_csrf_token');
      const q = new URLSearchParams({
        aid: '1459', app_name: 'tiktok_web', device_platform: 'web_pc', app_language: 'en', language: 'en', region: 'US', priority_region: 'US',
        os: 'windows', unified_sdk: '1', is_native_h5: '1', channel: 'tiktok_web', browser_language: 'en-US', browser_name: 'Mozilla',
        browser_online: 'true', browser_platform: 'Win32', cookie_enabled: 'true', screen_width: '1920', screen_height: '1080',
      });
      const r = await s.postForm(`https://www.tiktok.com/passport/web/user/check_email_registered/?${q.toString()}`, { email }, {
        headers: { accept: 'application/json, text/javascript', 'x-tt-passport-csrf-token': decodeURIComponent(csrf || ''), origin: 'https://www.tiktok.com', referer: 'https://www.tiktok.com/signup/phone-or-email/email' },
      });
      const bl = blocked(r, 'TikTok');
      if (bl) return bl;
      const b = r.json;
      if (b) {
        const d = b.data && typeof b.data === 'object' ? b.data : b;
        if (d.is_registered === true) return registered('TikTok signup flow reports this email is already registered');
        if (d.is_registered === false) return notRegistered('TikTok signup flow reports this email is not registered');
        if (d.error_code === 7 || /maximum number of attempts|too many|try again later/i.test(d.description || '')) {
          return unknown('TikTok requires its signed browser SDK for this lookup and rate-limited it from this connection (error 7) — retry from a residential connection');
        }
        if (d.error_code !== undefined || d.description) return unknown(`TikTok: ${d.description || 'no description'} (code ${d.error_code ?? '?'})`);
      }
      return unknown(`TikTok returned HTTP ${r.status} without an email verdict (warm-up HTTP ${warm.status})`);
    },
  },
  {
    key: 'snapchat', service: 'Snapchat (Bitmoji lookup)', domain: 'snapchat.com', url: 'https://www.snapchat.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      // Snapchat's public Bitmoji "find user by email" endpoint answers for Snapchat/Bitmoji accounts.
      const r = await s.request('https://bitmoji.api.snapchat.com/api/user/find', {
        method: 'POST', body: JSON.stringify({ email }), accept: 'application/json',
        headers: { 'content-type': 'text/plain', origin: 'https://www.snapchat.com', referer: 'https://www.snapchat.com/' },
      });
      if (r.status === 204) return notRegistered('Snapchat/Bitmoji lookup found no account for this email');
      if (r.status === 404) return notRegistered('Snapchat/Bitmoji lookup found no account for this email');
      const bl = blocked(r, 'Snapchat');
      if (bl) return bl;
      if (r.json?.account_type) return registered(`Snapchat/Bitmoji lookup found an account (type: ${r.json.account_type})`);
      if (r.json?.message && /not found|no user/i.test(r.json.message)) return notRegistered('Snapchat/Bitmoji lookup found no account for this email');
      return unknown(`Snapchat/Bitmoji lookup returned HTTP ${r.status} without an account verdict`);
    },
  },
  {
    key: 'pinterest', service: 'Pinterest', domain: 'pinterest.com', url: 'https://www.pinterest.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const data = JSON.stringify({ options: { url: '/v3/register/exists/', data: { email } }, context: {} });
      const params = new URLSearchParams({ source_url: '/signup/step1/', data, _: String(Date.now()) });
      const r = await s.get(`https://www.pinterest.com/resource/ApiResource/get/?${params.toString()}`, {
        headers: {
          accept: 'application/json, text/javascript, */*, q=0.01', 'x-pinterest-pws-handler': 'www/signup/[step].js', 'x-app-version': '2503cde',
          'x-requested-with': 'XMLHttpRequest', 'x-pinterest-source-url': '/signup/step1/', 'x-pinterest-appstate': 'active',
          origin: 'https://www.pinterest.com', referer: 'https://www.pinterest.com/',
        },
      });
      const bl = blocked(r, 'Pinterest');
      if (bl) return bl;
      const exists = r.json?.resource_response?.data;
      if (exists === true) return registered('Pinterest signup validator reports the email as registered');
      if (exists === false) return notRegistered('Pinterest signup validator reports the email as available');
      return unknown('unexpected response from Pinterest');
    },
  },
  {
    key: 'tumblr', service: 'Tumblr', domain: 'tumblr.com', url: 'https://www.tumblr.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://www.tumblr.com/', { ua: UA.safari });
      const token = page.body.match(/"API_TOKEN":"([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'Tumblr'); return bl || unknown('Tumblr did not expose its public API token'); }
      const headers = { accept: 'application/json', authorization: `Bearer ${token}`, origin: 'https://www.tumblr.com', referer: 'https://www.tumblr.com/register' };
      const radar = await s.get('https://www.tumblr.com/api/v2/radar', { headers, ua: UA.safari });
      const csrf = radar.headers['x-csrf'] || radar.headers['x-csrf-token'] || '';
      const r = await s.postJson('https://www.tumblr.com/api/v2/register/account/validate', { email, password: '1', tumblelog: 'osintuserprobe' }, { headers: { ...headers, 'x-csrf': csrf }, ua: UA.safari });
      const code = r.json?.response?.code;
      if (code === 2) return registered('Tumblr signup validator reports the email as taken');
      if (code === 1030) return notRegistered('Tumblr signup validator reports the email as available');
      const bl = blocked(r, 'Tumblr');
      return bl || unknown(`Tumblr returned an unexpected response${code !== undefined ? ` (code ${code})` : ''}`);
    },
  },
  {
    key: 'patreon', service: 'Patreon', domain: 'patreon.com', url: 'https://www.patreon.com/', category: 'social', confidence: 0.85,
    check: async (email, s) => {
      const params = new URLSearchParams({ include: 'user.null', 'fields[user]': '[]', 'json-api-version': '1.0', 'json-api-use-default-includes': 'false' });
      const payload = {
        data: {
          type: 'genericPatreonApi',
          attributes: { patreon_auth: { email, allow_account_creation: false }, auth_context: 'auth', ru: 'https://www.patreon.com/home' },
          relationships: {},
        },
      };
      const r = await s.request(`https://www.patreon.com/api/auth?${params.toString()}`, {
        method: 'POST', body: JSON.stringify(payload), accept: 'application/json',
        headers: { 'content-type': 'application/vnd.api+json', origin: 'https://www.patreon.com', referer: 'https://www.patreon.com/login' },
      });
      const bl = blocked(r, 'Patreon');
      if (bl) return bl;
      const attrs = r.json?.data?.attributes || {};
      const step = attrs.next_auth_step;
      if (step === 'password' || step === 'sso_required') {
        const providers = (attrs.supported_sso_providers || []).join(', ');
        return registered(`Patreon account exists (next step: ${step}${providers ? ` · SSO: ${providers}` : ''})`);
      }
      if (step === 'signup') return notRegistered('Patreon reports the email is available for a new account');
      return unknown(`Patreon returned an unexpected next step${step ? ` (${step})` : ''}`);
    },
  },
  {
    key: 'flickr', service: 'Flickr', domain: 'flickr.com', url: 'https://www.flickr.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://identity-api.flickr.com/migration?email=${encodeURIComponent(email)}`, { headers: { origin: 'https://identity.flickr.com', referer: 'https://identity.flickr.com/login', accept: 'application/json' } });
      const bl = blocked(r, 'Flickr');
      if (bl) return bl;
      if (r.json?.stat === 'ok') return registered('Flickr identity service reports an account for this email');
      if (r.json?.code === 1 || r.json?.code === 11) return notRegistered('Flickr reports no account for this email');
      return unknown('unexpected response from Flickr');
    },
  },
  {
    key: 'disqus', service: 'Disqus', domain: 'disqus.com', url: 'https://disqus.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const url = 'https://disqus.com/profile/signup/';
      const page = await s.get(url, { headers: { origin: 'https://disqus.com', referer: url, accept: 'text/html' } });
      const token = page.body.match(/name=['"]csrfmiddlewaretoken['"]\s+value=['"]([^'"]+)['"]/)?.[1] || s.cookie('csrftoken');
      if (!token) { const bl = blocked(page, 'Disqus'); return bl || unknown('Disqus did not provide a CSRF token'); }
      const r = await s.postForm(url, {
        csrfmiddlewaretoken: token, display_name: 'osintuser', email, password: '', tos: 'on', 'privacy-policy': 'on', 'age-declaration': 'on', 'data-sharing': 'on',
      }, { headers: { origin: 'https://disqus.com', referer: url, accept: 'text/html' } });
      const bl = blocked(r, 'Disqus');
      if (bl) return bl;
      if (r.body.includes('The e-mail address you specified is already in use')) return registered('Disqus signup reports this email is already in use');
      if (r.body.includes('errorlist')) return notRegistered('Disqus signup lists field errors but not an email-in-use error');
      return unknown('unexpected response from Disqus');
    },
  },
  {
    key: 'myspace', service: 'Myspace', domain: 'myspace.com', url: 'https://myspace.com/', category: 'social', confidence: 0.75,
    check: async (email, s) => {
      const page = await s.get('https://myspace.com/signup/email', { headers: { accept: 'text/html' } });
      const token = page.body.match(/<input[^>]*name="csrf"[^>]*value="([^"]+)"/)?.[1] || page.body.match(/<input[^>]*value="([^"]+)"[^>]*name="csrf"/)?.[1];
      if (!token) { const bl = blocked(page, 'Myspace'); return bl || unknown('Myspace did not provide a signup token'); }
      const r = await s.postForm('https://myspace.com/ajax/account/validateemail', { email }, {
        headers: { hash: token, origin: 'https://myspace.com', referer: 'https://myspace.com/signup/email', 'x-requested-with': 'XMLHttpRequest' },
      });
      const bl = blocked(r, 'Myspace');
      if (bl) return bl;
      if (r.body.includes('This email address was already used to create an account.')) return registered('Myspace reports this email is already used by an account');
      if (r.json?.validationResult === 'Success') return notRegistered('Myspace reports this email is available');
      return unknown('unexpected response from Myspace');
    },
  },
  {
    key: 'mewe', service: 'MeWe', domain: 'mewe.com', url: 'https://mewe.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://mewe.com/api/v2/auth/check/user/email', { email }, { headers: { accept: 'application/json, text/plain, */*', origin: 'https://mewe.com', referer: 'https://mewe.com/register' } });
      const bl = blocked(r, 'MeWe');
      if (bl) return bl;
      if (r.json?.exists === true) return registered('MeWe reports an account for this email');
      if (r.json?.exists === false) return notRegistered('MeWe reports the email is available');
      return unknown('unexpected response from MeWe');
    },
  },
  {
    key: 'plurk', service: 'Plurk', domain: 'plurk.com', url: 'https://www.plurk.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://www.plurk.com/Users/isEmailFound', { email }, {
        headers: { accept: '*/*', 'x-requested-with': 'XMLHttpRequest', origin: 'https://www.plurk.com', referer: 'https://www.plurk.com/' },
      });
      const bl = blocked(r, 'Plurk');
      if (bl) return bl;
      const t = r.body.trim();
      if (t === 'True') return registered('Plurk reports an account for this email');
      if (t === 'False') return notRegistered('Plurk reports no account for this email');
      return unknown('unexpected response from Plurk');
    },
  },
  {
    key: 'locket', service: 'Locket', domain: 'locketcamera.com', url: 'https://locketcamera.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const payload = {
        data: {
          analytics: {
            amplitude: { device_id: `${rand(8)}-${rand(4)}-${rand(4)}-${rand(4)}-${rand(12)}R`, session_id: Date.now() },
            experiments: { android_flag_1: 0, android_flag_2: 800, android_flag_3: 0, android_flag_4: 0, android_flag_5: 403, android_flag_6: 200, android_flag_7: 200, android_flag_8: 807, android_flag_9: 0, android_flag_10: 0 },
            google_analytics: { app_instance_id: rand(32) },
            android_version: '1.234.2', android_build: '577', platform: 'android',
          },
          operation: 'sign_in', email,
        },
      };
      const r = await s.postJson('https://api.locketcamera.com/validateEmailAddress', payload, { headers: { accept: '*/*', 'content-type': 'application/json; charset=utf-8' }, ua: UA.okhttp });
      const bl = blocked(r, 'Locket');
      if (bl) return bl;
      const res = r.json?.result || {};
      if (res.needs_registration === false && res.status === 200) return registered('Locket reports an existing account for this email');
      if (res.status === 601 || /does not exist/i.test(String(res.error || ''))) return notRegistered('Locket reports no account for this email');
      return unknown('unexpected response from Locket');
    },
  },
  {
    key: 'lovenudge', service: 'LoveNudge', domain: 'lovenudgeapp.com', url: 'https://lovenudgeapp.com/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const q = new URLSearchParams({ email, time_zone: 'UTC', app_version: '5.2.10' });
      const r = await s.get(`https://api.lovenudgeapp.com/api/register/check?${q.toString()}`, { accept: 'application/json', ua: UA.okhttp11 });
      const bl = blocked(r, 'LoveNudge');
      if (bl) return bl;
      if (r.json?.data === true) return registered('LoveNudge reports an account for this email');
      if (r.json?.data === false) return notRegistered('LoveNudge reports no account for this email');
      return unknown('unexpected response from LoveNudge');
    },
  },
  {
    key: 'strava', service: 'Strava', domain: 'strava.com', url: 'https://www.strava.com/', category: 'social', confidence: 0.85,
    check: async (email, s) => {
      const page = await s.get('https://www.strava.com/register/free?cta=sign-up&element=button&source=website_show', { headers: { accept: 'text/html', referer: 'https://www.strava.com/' } });
      const csrf = page.body.match(/<meta name="csrf-token" content="([^"]+)"/)?.[1];
      if (!csrf) { const bl = blocked(page, 'Strava'); return bl || unknown('Strava serves a Next.js signup page without the CSRF token this check needs — cannot verify from this connection'); }
      const r = await s.get(`https://www.strava.com/athletes/email_unique?email=${encodeURIComponent(email)}`, { headers: { 'x-csrf-token': csrf, 'x-requested-with': 'XMLHttpRequest', accept: '*/*', referer: 'https://www.strava.com/register/free' } });
      const bl = blocked(r, 'Strava');
      if (bl) return bl;
      const t = r.body.trim();
      if (t === 'false') return registered('Strava reports this email is already used by an account');
      if (t === 'true') return notRegistered('Strava reports this email is available');
      return unknown(`Strava returned an unexpected verdict (HTTP ${r.status})`);
    },
  },
  {
    key: 'imgur', service: 'Imgur', domain: 'imgur.com', url: 'https://imgur.com/', category: 'social', confidence: 0.75,
    check: async (email, s) => {
      await s.get('https://imgur.com/register?redirect=%2Fuser', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const r = await s.postForm('https://imgur.com/signin/ajax_email_available', { email }, { headers: { accept: '*/*', 'x-requested-with': 'XMLHttpRequest', origin: 'https://imgur.com', referer: 'https://imgur.com/register?redirect=%2Fuser' } });
      const bl = blocked(r, 'Imgur');
      if (bl) return bl;
      const available = r.json?.data?.available;
      if (available === true) return notRegistered('Imgur reports this email is available');
      if (available === false) return registered('Imgur reports this email is already registered');
      if (/invalid email domain/i.test(r.body)) return unknown('Imgur rejects this email domain');
      return unknown('unexpected response from Imgur');
    },
  },
  {
    key: 'soundcloud', service: 'SoundCloud', domain: 'soundcloud.com', url: 'https://soundcloud.com/', category: 'social', confidence: 0.75,
    check: async (email, s) => {
      let clientId = '';
      const home = await s.get('https://soundcloud.com/', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const blHome = blocked(home, 'SoundCloud');
      if (blHome) return blHome;
      clientId = home.body.match(/"clientId":"([A-Za-z0-9]{32})"/)?.[1] || home.body.match(/client_id["=:]+([A-Za-z0-9]{32})/)?.[1] || '';
      if (!clientId) {
        const scripts = [...home.body.matchAll(/<script[^>]+src="([^"]+)"/g)].map((m) => m[1]).filter((u) => /a-v2\.sndcdn\.com\/assets\//.test(u)).slice(0, 12);
        for (const script of scripts) {
          const js = await s.get(script, { headers: { accept: '*/*' } });
          if (js.status !== 200) continue;
          clientId = js.body.match(/client_id\s*[:=]\s*["']([A-Za-z0-9]{32})["']/)?.[1] || js.body.match(/["']client_id["']\s*:\s*["']([A-Za-z0-9]{32})["']/)?.[1] || '';
          if (clientId) break;
        }
      }
      if (!clientId) return unknown('SoundCloud did not expose a public client id on its pages');
      const r = await s.get(`https://api-auth.soundcloud.com/web-auth/identifier?q=${encodeURIComponent(email)}&client_id=${clientId}`, { headers: { accept: 'application/json', origin: 'https://soundcloud.com', referer: 'https://soundcloud.com/' } });
      const bl = blocked(r, 'SoundCloud');
      if (bl) return bl;
      const st = r.json?.status;
      if (st === 'in_use') return registered('SoundCloud reports this email is in use');
      if (st === 'available') return notRegistered('SoundCloud reports this email is available');
      return unknown('unexpected response from SoundCloud');
    },
  },
  {
    key: 'discord', service: 'Discord', domain: 'discord.com', url: 'https://discord.com/', category: 'social', confidence: 0.75,
    check: async (email, s) => {
      const r = await s.postJson('https://discord.com/api/v9/auth/register', {
        fingerprint: '', email, username: rand(20), password: `${rand(16)}Aa1!`, invite: null, consent: true,
        date_of_birth: '', gift_code_sku_id: null, captcha_key: null,
      }, { headers: { accept: '*/*', origin: 'https://discord.com', referer: 'https://discord.com/register' } });
      const bl = r.status === 429 ? unknown(`Discord rate-limited the signup check (HTTP 429)`) : (r.status === 403 || r.status === 401 ? blocked(r, 'Discord') : null);
      if (bl) return bl;
      const b = r.json;
      const emailErr = b?.errors?.email?._errors?.[0];
      if (emailErr?.code === 'EMAIL_ALREADY_REGISTERED' || /already registered/i.test(emailErr?.message || '')) return registered('Discord signup validator reports this email is already registered');
      if (Array.isArray(b?.captcha_key) && b.captcha_key.length && !emailErr) return unknown('Discord requires a captcha before revealing email availability');
      if (emailErr || (b?.errors && Object.keys(b.errors).length)) return notRegistered('Discord signup validator returned field errors without an email-in-use error');
      if (r.status === 200 && b?.token) return unknown('Discord accepted a registration probe — response suppressed');
      return unknown(`Discord returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'lastfm', service: 'Last.fm', domain: 'last.fm', url: 'https://www.last.fm/', category: 'social', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://www.last.fm/join', { headers: { accept: 'text/html' } });
      if (/Client Challenge|Enable JavaScript and cookies to continue|captcha-delivery/i.test(page.body) || page.status === 403) {
        return unknown('Last.fm served a bot challenge on its signup page — retry from a residential connection');
      }
      const token = s.cookie('csrftoken');
      if (!token) { const bl = blocked(page, 'Last.fm'); return bl || unknown('Last.fm did not provide a CSRF cookie (signup flow changed)'); }
      const r = await s.postForm('https://www.last.fm/join/partial/validate', { csrfmiddlewaretoken: token, userName: '', email }, { headers: { accept: '*/*', referer: 'https://www.last.fm/join', 'x-requested-with': 'XMLHttpRequest' } });
      const bl = blocked(r, 'Last.fm');
      if (bl) return bl;
      const errs = r.json?.email?.error_messages || [];
      if (errs.some((m) => /already registered/i.test(String(m)))) return registered('Last.fm reports this email is already registered');
      if (r.json?.email && Array.isArray(errs) && errs.length === 0) return notRegistered('Last.fm reports this email is available');
      return unknown('unexpected response from Last.fm');
    },
  },
  {
    key: 'okcupid', service: 'OkCupid', domain: 'okcupid.com', url: 'https://www.okcupid.com/', category: 'dating', confidence: 0.75,
    check: async (email, s) => {
      const deviceId = Array.from({ length: 22 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
      const baseHeaders = {
        accept: 'application/json', 'content-type': 'application/json', 'x-okcupid-device-id': `Android; Pixel 6; 13; ${deviceId};`,
        'x-okcupid-app': 'OkCupid Android App 115.1.0', 'x-okcupid-platform': 'Android', 'x-okcupid-version': '115.1.0', 'x-okcupid-locale': 'en-US',
        'x-match-useragent': 'OkCupid/115.1.0 REL/13', 'x-okcupid-auth-v': '1', 'x-okcupid-emulator': 'false',
      };
      const tok = await s.postJson('https://e2p-okapi.api.okcupid.com/graphql/AnonAuthToken', {
        operationName: 'AnonAuthToken', variables: { input: { deviceId, siteCode: 36 } },
        query: 'mutation AnonAuthToken($input: AuthAnonymousInput!) { authAnonymous(input: $input) { token } }',
        extensions: { clientLibrary: { name: 'apollo-kotlin', version: '4.4.3' } },
      }, { headers: { ...baseHeaders, 'x-apollo-operation': 'AnonAuthToken', 'x-emb-path': '/graphql/AnonAuthToken' }, ua: 'Android 115.1.0' });
      const bl = blocked(tok, 'OkCupid');
      if (bl) return bl;
      const token = tok.json?.data?.authAnonymous?.token;
      if (!token) return unknown('OkCupid did not return an anonymous auth token');
      const r = await s.postJson('https://e2p-okapi.api.okcupid.com/graphql/ValidateEmail', {
        operationName: 'ValidateEmail', variables: { email }, query: 'query ValidateEmail($email: String!) { auth { isEmailValid(email: $email) } }',
        extensions: { clientLibrary: { name: 'apollo-kotlin', version: '4.4.3' } },
      }, { headers: { ...baseHeaders, authorization: token, 'x-apollo-operation': 'ValidateEmail', 'x-emb-path': '/graphql/ValidateEmail' }, ua: 'Android 115.1.0' });
      const bl2 = blocked(r, 'OkCupid');
      if (bl2) return bl2;
      const valid = r.json?.data?.auth?.isEmailValid;
      if (valid === false) return registered('OkCupid reports this email is already in use');
      if (valid === true) return notRegistered('OkCupid reports this email is not registered');
      return unknown('unexpected response from OkCupid');
    },
  },
  {
    key: 'ekontakti', service: 'e-kontakti.fi', domain: 'e-kontakti.fi', url: 'https://e-kontakti.fi/', category: 'dating', confidence: 0.75,
    check: async (email, s) => {
      const r = await s.postJson('https://e-kontakti.fi/api/members/validate-email-address', { text: email }, { headers: { accept: 'application/json', origin: 'https://e-kontakti.fi', referer: 'https://e-kontakti.fi/' } });
      const bl = blocked(r, 'e-kontakti.fi');
      if (bl) return bl;
      const av = r.json?.response;
      if (av?.addressIncorrectFormat === false) {
        if (av.addressAlreadyInUse === true) return registered('e-kontakti.fi reports this email is already in use');
        if (av.addressAlreadyInUse === false) return notRegistered('e-kontakti.fi reports this email is available');
      }
      return unknown('unexpected response from e-kontakti.fi');
    },
  },
];

function parseInstagram(b) {
  const emailErrs = Array.isArray(b?.errors?.email) ? b.errors.email : (b?.errors?.email ? [b.errors.email] : []);
  const codes = emailErrs.map((e) => (typeof e === 'string' ? e : `${e.code || ''} ${e.message || ''}`)).join(' ');
  if (/email_is_taken|email_sharing_limit/i.test(codes)) return registered('Instagram signup validation reports the email as taken');
  if (b?.status === 'fail') return unknown(`Instagram signup validation failed without an email verdict (${b.message || 'rate-limited / captcha'})`);
  if (emailErrs.length === 0) return notRegistered('Instagram signup validation raised no email-taken error for this address');
  return unknown('unexpected Instagram signup response');
}
