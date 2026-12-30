import { registered, notRegistered, unknown, blocked, uuid, rand } from '../account-kit.mjs';

/** Software, developer and gaming services. */
export const TECH_SITES = [
  /* ------------------------------ software & cloud ------------------------------ */
  {
    key: 'microsoft', service: 'Microsoft account', domain: 'microsoft.com', url: 'https://account.microsoft.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://login.microsoftonline.com/common/GetCredentialType', { username: email, isOtherIdpSupported: true }, {
        headers: { accept: 'application/json', origin: 'https://login.microsoftonline.com', referer: 'https://login.microsoftonline.com/' },
      });
      const bl = blocked(r, 'Microsoft');
      if (bl) return bl;
      const b = r.json || {};
      if (b.ThrottleStatus) return unknown('Microsoft is throttling lookups from this connection — the answer cannot be trusted');
      const kinds = { 0: 'work or school', 5: 'personal', 6: 'personal and work' };
      if (b.IfExistsResult in kinds) return registered(`Microsoft reports an account for this email (${kinds[b.IfExistsResult]})`);
      if (b.IfExistsResult === 1) return notRegistered('Microsoft reports no account for this email');
      return unknown('unexpected response from Microsoft');
    },
  },
  {
    key: 'adobe', service: 'Adobe', domain: 'adobe.com', url: 'https://www.adobe.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://auth.services.adobe.com/signin/v2/users/accounts', { username: email, usernameType: 'EMAIL' }, {
        headers: { accept: 'application/json, text/plain, */*', 'x-ims-clientid': 'BehanceWebSusi1', origin: 'https://auth.services.adobe.com', referer: 'https://www.behance.net/' },
      });
      const bl = blocked(r, 'Adobe');
      if (bl) return bl;
      if (!Array.isArray(r.json)) return unknown('unexpected response body from Adobe');
      if (!r.json.length) return notRegistered('Adobe reports no account for this email');
      const methods = r.json.flatMap((a) => a.authenticationMethods || []).map((m) => m.id).filter(Boolean);
      const kind = methods.includes('password') ? 'password' : (methods[0] || 'federated login');
      return registered(`Adobe account exists for this email (sign-in method: ${kind})`);
    },
  },
  {
    key: 'dropbox', service: 'Dropbox', domain: 'dropbox.com', url: 'https://www.dropbox.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const page = await s.get('https://www.dropbox.com/', { headers: { accept: 'application/json', referer: 'https://www.dropbox.com/', origin: 'https://www.dropbox.com' } });
      const csrf = s.cookie('t');
      if (!csrf) { const bl = blocked(page, 'Dropbox'); return bl || unknown('Dropbox did not provide a CSRF token'); }
      const r = await s.postJson('https://www.dropbox.com/2/account/check_user_with_email_exists', { email }, {
        headers: { accept: 'application/json', referer: 'https://www.dropbox.com/', origin: 'https://www.dropbox.com', 'x-csrf-token': csrf },
      });
      const bl = blocked(r, 'Dropbox');
      if (bl) return bl;
      const b = r.json || {};
      if (b.exists === true || b.exists_as_recovery_email === true || b.has_passkey === true) {
        const bits = [];
        if (b.exists) bits.push('account');
        if (b.exists_as_recovery_email) bits.push('recovery email');
        if (b.has_passkey) bits.push('passkey');
        return registered(`Dropbox reports this email is registered (${bits.join(', ')})`);
      }
      if (b.exists === false) return notRegistered('Dropbox reports this email is not registered');
      return unknown('unexpected response from Dropbox');
    },
  },
  {
    key: 'canva', service: 'Canva', domain: 'canva.com', url: 'https://www.canva.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://www.canva.com/_ajax/authnflow/user-authentication-methods', { C: 'Linux / Chrome', 'A?': 'E', L: email }, {
        headers: { referer: 'https://www.canva.com/login', 'x-requested-with': 'XMLHttpRequest', accept: 'application/json, text/plain, */*', origin: 'https://www.canva.com' },
      });
      const bl = blocked(r, 'Canva');
      if (bl) return bl;
      if (!r.body) return unknown(`Canva returned HTTP ${r.status} without a body`);
      const a = r.body.indexOf('{'); const z = r.body.lastIndexOf('}');
      let b = null;
      try { b = a >= 0 ? JSON.parse(r.body.slice(a, z + 1)) : null; } catch { b = null; }
      if (r.status === 418 || b?.statusCode === 418) return unknown('Canva refused the check (HTTP 418) — its auth endpoint now expects a browser-generated request');
      const action = b?.B?.['A?'];
      if (action === 'A') return registered('Canva reports an existing account for this email');
      if (action === 'B') return notRegistered('Canva reports no account for this email');
      return unknown('unexpected response from Canva');
    },
  },
  {
    key: 'figma', service: 'Figma', domain: 'figma.com', url: 'https://www.figma.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.get(`https://www.figma.com/api/session/available_auth_methods?email=${encodeURIComponent(email)}&form_intent=sign_up`, { headers: { referer: 'https://www.figma.com/signup', accept: 'application/json, text/plain, */*' } });
      const bl = blocked(r, 'Figma');
      if (bl) return bl;
      if (r.json?.error === true) return unknown(`Figma API error: ${r.json.message || 'unknown'}`);
      const methods = r.json?.meta?.available_methods || [];
      if (methods.includes('sign_in')) return registered('Figma reports this email belongs to an existing account');
      if (methods.includes('sign_up')) return notRegistered('Figma reports this email is available for sign-up');
      return unknown('unexpected response from Figma');
    },
  },
  {
    key: 'lastpass', service: 'LastPass', domain: 'lastpass.com', url: 'https://www.lastpass.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const q = new URLSearchParams({ check: 'avail', skipcontent: '1', mistype: '1', username: email });
      const r = await s.get(`https://lastpass.com/create_account.php?${q.toString()}`, { headers: { accept: '*/*', referer: 'https://lastpass.com/', 'x-requested-with': 'XMLHttpRequest' } });
      const bl = blocked(r, 'LastPass');
      if (bl) return bl;
      const t = r.body.trim();
      if (t === 'no') return registered('LastPass reports this email is already registered');
      if (t === 'ok') return notRegistered('LastPass reports this email is available');
      return unknown('unexpected response from LastPass');
    },
  },
  {
    key: 'neocities', service: 'Neocities', domain: 'neocities.org', url: 'https://neocities.org/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postForm('https://neocities.org/create_validate', { field: 'email', value: email, is_education: 'false' }, {
        headers: { accept: 'application/json, text/plain, */*', 'x-requested-with': 'XMLHttpRequest', origin: 'https://neocities.org', referer: 'https://neocities.org/' },
      });
      const bl = blocked(r, 'Neocities');
      if (bl) return bl;
      if (r.json?.error) {
        if (/already exists/i.test(r.json.error)) return registered('Neocities reports this email is already registered');
        return unknown(`Neocities: ${r.json.error}`);
      }
      if (r.json?.result === 'ok') return notRegistered('Neocities reports this email is available');
      return unknown('unexpected response from Neocities');
    },
  },
  {
    key: 'gumroad', service: 'Gumroad', domain: 'gumroad.com', url: 'https://gumroad.com/', category: 'software', confidence: 0.75,
    check: async (email, s) => {
      const page = await s.get('https://gumroad.com/signup', { headers: { accept: 'text/html,application/xhtml+xml' } });
      const token = page.body.match(/<meta name="csrf-token" content="([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'Gumroad'); return bl || unknown('Gumroad did not provide a signup token'); }
      const r = await s.postJson('https://gumroad.com/signup', { user: { email, password: '' } }, {
        headers: { origin: 'https://gumroad.com', referer: 'https://gumroad.com/signup', 'x-csrf-token': token, 'x-inertia': 'true', 'x-requested-with': 'XMLHttpRequest', accept: 'text/html, application/xhtml+xml' },
      });
      const bl = blocked(r, 'Gumroad');
      if (bl) return bl;
      const d = r.json || {};
      const msg = String(d.props?.flash?.message || '');
      const errs = d.props?.errors || {};
      if (/An account already exists with this email/i.test(msg)) return registered('Gumroad reports an account already exists with this email');
      if (/Password is too short|can't be blank/i.test(msg)) return notRegistered('Gumroad reports the email is available (only the password was rejected)');
      if (Object.keys(errs).length) {
        if (errs.email) return registered(`Gumroad reports this email is already registered (${String(errs.email)})`);
        return notRegistered('Gumroad reports the email is free (other fields rejected)');
      }
      return unknown('Gumroad returned the signup page without an email verdict');
    },
  },
  {
    key: 'atlassian', service: 'Atlassian', domain: 'atlassian.com', url: 'https://www.atlassian.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://id.atlassian.com/rest/check-username', { username: email }, { headers: { accept: 'application/json', referer: 'https://id.atlassian.com/login', origin: 'https://id.atlassian.com' } });
      const bl = blocked(r, 'Atlassian');
      if (bl) return bl;
      const b = r.json || {};
      if (b.action === 'signup') return notRegistered('Atlassian reports no account for this email');
      if (b.action === 'no_action' || b.action === 'social_login') {
        const ways = Object.entries(b.identities || {}).filter(([, on]) => on).map(([k]) => k);
        return registered(`Atlassian reports an account for this email${ways.length ? ` (sign-in: ${ways.join(', ')})` : ''}`);
      }
      if (b.action === 'redirect') return registered('Atlassian reports an account for this email (company SSO login)');
      return unknown('unexpected response from Atlassian');
    },
  },
  {
    key: 'wordpress', service: 'WordPress.com', domain: 'wordpress.com', url: 'https://wordpress.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://public-api.wordpress.com/rest/v1.1/users/${encodeURIComponent(email)}/auth-options?http_envelope=1`, {
        headers: { accept: 'application/json', referer: 'https://public-api.wordpress.com/wp-admin/rest-proxy/?v=2.0' },
      });
      const bl = blocked(r, 'WordPress.com');
      if (bl) return bl;
      const j = r.json || {};
      const body = j.body && typeof j.body === 'object' ? j.body : j;
      const innerCode = body.code ?? j.code;
      const innerError = body.error;
      if (innerError === 'login_auth_options_throttled') return unknown('WordPress.com is limiting this connection for a while');
      if (innerCode === 200) return registered('WordPress.com reports an account for this email');
      if (innerCode === 403 && innerError === 'email_login_not_allowed') return registered('WordPress.com reports an account for this email (username-only login)');
      if (innerCode === 404 && innerError === 'unknown_user') return notRegistered('WordPress.com reports no account for this email');
      return unknown(`WordPress.com returned an unexpected response${innerError ? ` (${innerError})` : ''}`);
    },
  },
  {
    key: 'zoho', service: 'Zoho', domain: 'zoho.com', url: 'https://www.zoho.com/', category: 'software', confidence: 0.85,
    check: async (email, s) => {
      await s.get('https://accounts.zoho.com/signin', { headers: { origin: 'https://accounts.zoho.com', referer: 'https://accounts.zoho.com/' } });
      const csrf = s.cookie('iamcsr');
      if (!csrf) return unknown('Zoho did not provide its CSRF cookie');
      const r = await s.postForm(`https://accounts.zoho.com/signin/v2/lookup/${encodeURIComponent(email)}`, {
        mode: 'primary', servicename: 'ZohoCRM', serviceurl: 'https://crm.zoho.com/crm/ShowHomePage.do', service_language: 'en',
      }, {
        headers: {
          accept: 'application/json', origin: 'https://accounts.zoho.com', referer: 'https://accounts.zoho.com/',
          'x-zcsrf-token': `iamcsrcoo=${csrf}`,
        },
      });
      const bl = blocked(r, 'Zoho');
      if (bl) return bl;
      const b = r.json || {};
      const msg = String(b.message || '');
      if (b.status_code === 201 || /^user exists$/i.test(msg)) return registered('Zoho reports an account for this email');
      if (/user does not exists/i.test(msg)) return notRegistered('Zoho reports no account for this email');
      if (/user exists in another dc/i.test(msg)) return registered('Zoho reports an account for this email (another data centre)');
      if (/marked as spam/i.test(msg)) return registered('Zoho reports an account for this email (marked as spam/closed)');
      return unknown(`Zoho returned an unexpected response${msg ? ` (${msg})` : ''}`);
    },
  },
  {
    key: 'wix', service: 'Wix', domain: 'wix.com', url: 'https://www.wix.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://users.wix.com/wix-users/v1/userAccountsByEmail', { email }, {
        headers: { accept: 'application/json, text/plain, */*', 'x-wix-client-artifact-id': 'login-react-app', origin: 'https://users.wix.com', referer: 'https://users.wix.com/signin/signup' },
      });
      const bl = blocked(r, 'Wix');
      if (bl) return bl;
      if (r.status === 404) return notRegistered('Wix reports no account for this email');
      if (r.status === 200 && r.json) {
        if (Array.isArray(r.json.accountsData) && r.json.accountsData.length > 0) return registered('Wix reports an account for this email');
        return notRegistered('Wix reports no account for this email');
      }
      return unknown('unexpected response from Wix');
    },
  },
  {
    key: 'wondershare', service: 'Wondershare', domain: 'wondershare.com', url: 'https://www.wondershare.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const base = { accept: 'application/json, text/plain, */*', 'x-lang': 'en-us' };
      const csrf = await s.get('https://accounts.wondershare.com/api/v3/csrf-token', { headers: { ...base, referer: 'https://accounts.wondershare.com/m/login?site=www.wondershare.com' } });
      const token = s.cookie('req_identity');
      if (!token) { const bl = blocked(csrf, 'Wondershare'); return bl || unknown('Wondershare did not return its CSRF token'); }
      const r = await s.putJson('https://accounts.wondershare.com/api/v3/account/inspect', { email }, {
        headers: { ...base, 'x-csrf-token': token, origin: 'https://accounts.wondershare.com', referer: 'https://accounts.wondershare.com/m/register' },
      });
      const bl = blocked(r, 'Wondershare');
      if (bl) return bl;
      const exist = r.json?.data?.exist;
      if (exist === 1) return registered('Wondershare reports an account for this email');
      if (exist === 2) return notRegistered('Wondershare reports no account for this email');
      return unknown('unexpected response from Wondershare');
    },
  },
  {
    key: 'moz', service: 'Moz', domain: 'moz.com', url: 'https://moz.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://moz.com/app-api/jsonrpc/user.create.validate', {
        jsonrpc: '2.0', id: uuid(), method: 'user.create.validate', params: { data: { user: { email } } },
      }, { headers: { accept: 'application/json', origin: 'https://moz.com', referer: 'https://moz.com/checkout/freetrial/signup/pro_medium/monthly' } });
      const bl = blocked(r, 'Moz');
      if (bl) return bl;
      const errors = r.json?.result?.errors;
      if (!Array.isArray(errors)) return unknown('unexpected response from Moz');
      const pairs = new Set(errors.map((e) => `${e?.data?.key}|${e?.data?.issue}`));
      if (pairs.has('user.email|param-is-duplicate')) return registered('Moz reports this email is already registered');
      if (pairs.size === 1 && pairs.has('user.password|param-is-missing')) return notRegistered('Moz reports this email is available');
      return unknown('unexpected response from Moz');
    },
  },
  {
    key: 'insightly', service: 'Insightly', domain: 'insightly.com', url: 'https://www.insightly.com/', category: 'software', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://accounts.insightly.com/signup/isemailvalid', { emailaddress: email }, {
        headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', origin: 'https://accounts.insightly.com', referer: 'https://accounts.insightly.com/?plan=trial' },
      });
      const bl = blocked(r, 'Insightly');
      if (bl) return bl;
      if (r.body.includes('An account exists for this address.')) return registered('Insightly reports an account exists for this address');
      if (r.body.trim() === 'true') return notRegistered('Insightly reports this email is available');
      return unknown('unexpected response from Insightly');
    },
  },
  {
    key: 'docker', service: 'Docker Hub', domain: 'docker.com', url: 'https://hub.docker.com/', category: 'software', confidence: 0.7,
    check: async (email, s) => {
      const r = await s.postJson('https://hub.docker.com/v2/users/signup/', { email, password: '', recaptcha_response: '', redirect_value: '', subscribe: true, username: '' }, {
        headers: { accept: 'application/json', referer: 'https://hub.docker.com/signup', origin: 'https://hub.docker.com' },
      });
      const bl = blocked(r, 'Docker Hub');
      if (bl) return bl;
      const text = r.body || '';
      if (/This email is already in use/i.test(text)) return registered('Docker Hub reports this email is already in use');
      if (/recaptcha|captcha/i.test(text)) return unknown('Docker Hub requires a captcha before revealing email availability');
      if (r.status === 404) return unknown('Docker Hub retired its public signup validator (HTTP 404)');
      if (/password|username/i.test(text) && !/email/i.test(text)) return notRegistered('Docker Hub reported field errors for password/username but not the email');
      return unknown(`Docker Hub returned HTTP ${r.status} without an email verdict`);
    },
  },

  /* --------------------------------- developer ---------------------------------- */
  {
    key: 'huggingface', service: 'Hugging Face', domain: 'huggingface.co', url: 'https://huggingface.co/', category: 'dev', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://huggingface.co/api/check-user-email', { email }, { headers: { accept: '*/*', referer: 'https://huggingface.co/join', origin: 'https://huggingface.co' } });
      const bl = blocked(r, 'Hugging Face');
      if (bl) return bl;
      if (/already exists/i.test(r.body)) return registered('Hugging Face reports an account already exists for this email');
      if (/This email address is available/i.test(r.body)) return notRegistered('Hugging Face reports this email is available');
      return unknown(`Hugging Face returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'replit', service: 'Replit', domain: 'replit.com', url: 'https://replit.com/', category: 'dev', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://replit.com/data/user/exists', { email }, { headers: { accept: 'application/json', origin: 'https://replit.com', referer: 'https://replit.com/signup', 'x-requested-with': 'XMLHttpRequest' } });
      const bl = blocked(r, 'Replit');
      if (bl) return bl;
      if (r.json?.exists === true) return registered('Replit reports an account for this email');
      if (r.json?.exists === false) return notRegistered('Replit reports no account for this email');
      return unknown('unexpected response from Replit');
    },
  },
  {
    key: 'hackerrank', service: 'HackerRank', domain: 'hackerrank.com', url: 'https://www.hackerrank.com/', category: 'dev', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://www.hackerrank.com/auth/valid_email', { email }, { headers: { accept: 'application/json', origin: 'https://www.hackerrank.com', referer: 'https://www.hackerrank.com/' } });
      const bl = blocked(r, 'HackerRank');
      if (bl) return bl;
      if (r.json?.internal_status_code === 'already_registered') return registered('HackerRank reports this email is already registered');
      if (r.json?.status === true) return notRegistered('HackerRank reports this email is available');
      return unknown('unexpected response from HackerRank');
    },
  },
  {
    key: 'hackerone', service: 'HackerOne', domain: 'hackerone.com', url: 'https://hackerone.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://hackerone.com/sign_up', { headers: { accept: 'text/html', referer: 'https://hackerone.com/users/sign_in' } });
      const csrf = page.body.match(/<meta name="csrf-token" content="([^"]+)"/)?.[1];
      if (!csrf) { const bl = blocked(page, 'HackerOne'); return bl || unknown('HackerOne did not provide a CSRF token'); }
      const r = await s.postForm('https://hackerone.com/users', {
        'user[name]': 'St33l_h3art_g3t_n0_l0v3', 'user[username]': 'kn0wl3dg3_is_curs3', 'user[email]': email,
        'user[password]': 'thisw0rldwasn3v3rg00d', 'user[password_confirmation]': 'mismatch_on_purpose',
      }, {
        headers: {
          'x-requested-with': 'XMLHttpRequest', accept: 'application/json, text/javascript, */*; q=0.01', 'x-csrf-token': csrf,
          origin: 'https://hackerone.com', referer: 'https://hackerone.com/users/sign_up',
        },
      });
      const bl = blocked(r, 'HackerOne');
      if (bl) return bl;
      const errors = r.json?.errors || {};
      if (String(errors.email || '').includes('has already been taken')) return registered('HackerOne reports this email has already been taken');
      if (Object.keys(errors).length && !errors.email) return notRegistered('HackerOne reports validation errors but not an email-taken error');
      return unknown('unexpected response from HackerOne');
    },
  },
  {
    key: 'hackthebox', service: 'Hack The Box', domain: 'hackthebox.com', url: 'https://www.hackthebox.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      await s.get('https://account.hackthebox.com/register', { headers: { accept: 'text/html' } });
      const raw = s.cookie('XSRF-TOKEN');
      if (!raw) return unknown('Hack The Box did not provide an XSRF token');
      const r = await s.postJson('https://account.hackthebox.com/api/v1/user/email/verify', { email }, {
        headers: {
          accept: 'application/json', 'x-requested-with': 'XMLHttpRequest', 'x-xsrf-token': decodeURIComponent(raw),
          origin: 'https://account.hackthebox.com', referer: 'https://account.hackthebox.com/register',
        },
      });
      const bl = blocked(r, 'Hack The Box');
      if (bl) return bl;
      if (r.status === 422 && /cannot use this email address/i.test(r.body)) return registered('Hack The Box reports this email cannot be used (already registered)');
      if (r.status === 200 || r.status === 204) return notRegistered('Hack The Box reports this email is available');
      return unknown(`Hack The Box returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'hackerearth', service: 'HackerEarth', domain: 'hackerearth.com', url: 'https://www.hackerearth.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://www.hackerearth.com/api/v1/sparta/auth/signup/?sxhr=true&next=/community/dashboard/', {
        first_name: 'Hunan', last_name: 'Code', email, password: '', policy_accepted: true, next: '/community/dashboard/',
      }, { headers: { accept: 'application/json', origin: 'https://www.hackerearth.com', referer: 'https://www.hackerearth.com' } });
      const bl = blocked(r, 'HackerEarth');
      if (bl) return bl;
      const errors = r.json?.errors || {};
      const emailError = String(errors.email || '');
      if (/already registered/i.test(emailError)) return registered('HackerEarth reports this email is already registered');
      if (errors.password && !emailError) return notRegistered('HackerEarth reports the email is free (only the password was rejected)');
      return unknown('unexpected response from HackerEarth');
    },
  },
  {
    key: 'codecademy', service: 'Codecademy', domain: 'codecademy.com', url: 'https://www.codecademy.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://www.codecademy.com/register', { headers: { accept: 'text/html', referer: 'https://www.codecademy.com/register?redirect=%2F' } });
      const csrf = page.body.match(/<meta name="csrf-token" content="([^"]+)"/)?.[1] || page.body.match(/name="csrf-token" content="([^"]+)"/)?.[1];
      if (!csrf) { const bl = blocked(page, 'Codecademy'); return bl || unknown('Codecademy did not provide a CSRF token'); }
      const r = await s.postJson('https://www.codecademy.com/register/validate', { user: { email } }, {
        headers: { accept: 'application/json', referer: 'https://www.codecademy.com/register?redirect=%2F', origin: 'https://www.codecademy.com', 'x-csrf-token': csrf },
      });
      if (r.status === 429 || r.status === 403) return unknown(`Codecademy refused the check from this connection (HTTP ${r.status})`);
      if (r.status === 400 && /has already been taken/i.test(r.body)) return registered('Codecademy reports this email has already been taken');
      if (r.status === 200) return notRegistered('Codecademy reports this email is available');
      return unknown(`Codecademy returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'devrant', service: 'DevRant', domain: 'devrant.com', url: 'https://devrant.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://devrant.com/api/users', {
        app: '3', type: '1', email, username: '', password: '', guid: '', plat: '3', sid: '', seid: '',
      }, { headers: { accept: 'application/json, text/javascript, */*; q=0.01', 'x-requested-with': 'XMLHttpRequest', origin: 'https://devrant.com', referer: 'https://devrant.com/feed/top/month?login=1' } });
      const bl = blocked(r, 'DevRant');
      if (bl) return bl;
      const b = r.json || {};
      if (b.error === 'The email specified is already registered to an account.') return registered('DevRant reports this email is already registered');
      if (b.error_field === 'username') return notRegistered('DevRant reports the email is free (only the username was rejected)');
      return unknown('unexpected response from DevRant');
    },
  },
  {
    key: 'qiita', service: 'Qiita', domain: 'qiita.com', url: 'https://qiita.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://qiita.com/signup?callback_action=login_or_signup&realm=qiita', { headers: { accept: 'text/html' } });
      const token = page.body.match(/name="csrf-token" content="([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'Qiita'); return bl || unknown('Qiita did not provide a CSRF token'); }
      const r = await s.postForm('https://qiita.com/registration', { authenticity_token: token, 'user[url_name]': '', 'user[email]': email, 'user[password]': '' }, { headers: { accept: 'application/json, text/html', origin: 'https://qiita.com', referer: 'https://qiita.com/signup' } });
      const bl = blocked(r, 'Qiita');
      if (bl) return bl;
      const m = r.body.match(/"errors":\{"email":\[([^\]]*)\]/);
      if (m && /has already been taken/i.test(m[1])) return registered('Qiita reports this email has already been taken');
      if (m && m[1].trim() === '') return notRegistered('Qiita reports this email is available');
      return unknown('unexpected response from Qiita');
    },
  },
  {
    key: 'rubygems', service: 'RubyGems', domain: 'rubygems.org', url: 'https://rubygems.org/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const page = await s.get('https://rubygems.org/sign_up', { headers: { accept: 'text/html' } });
      const token = page.body.match(/name="authenticity_token" value="([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'RubyGems'); return bl || unknown('RubyGems did not provide an authenticity token'); }
      const r = await s.postForm('https://rubygems.org/users', {
        authenticity_token: token, 'user[full_name]': '', 'user[email]': email, 'user[handle]': '', 'user[password]': '', 'user[public_email]': '0', commit: 'Sign up',
      }, { headers: { accept: 'text/html', origin: 'https://rubygems.org', referer: 'https://rubygems.org/sign_up' } });
      const bl = blocked(r, 'RubyGems');
      if (bl) return bl;
      if (r.body.includes('has already been taken')) return registered('RubyGems reports this email has already been taken');
      if (r.body.includes('prohibited this user from being saved') || r.body.includes("Password can't be blank")) return notRegistered('RubyGems reports the email is free (other fields rejected)');
      return unknown('unexpected response from RubyGems');
    },
  },
  {
    key: 'teamtreehouse', service: 'Team Treehouse', domain: 'teamtreehouse.com', url: 'https://teamtreehouse.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const signup = 'https://teamtreehouse.com/subscribe/new?trial=yes';
      const page = await s.get(signup, { headers: { accept: 'text/html' } });
      const token = page.body.match(/name="csrf-token" content="([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'Team Treehouse'); return bl || unknown('Team Treehouse did not provide a CSRF token'); }
      const r = await s.postForm('https://teamtreehouse.com/account/email_address', { email }, { headers: { accept: '*/*', 'x-csrf-token': token, 'x-requested-with': 'XMLHttpRequest', referer: signup, origin: 'https://teamtreehouse.com' } });
      const bl = blocked(r, 'Team Treehouse');
      if (bl) return bl;
      if (r.body.includes('that email address is taken.')) return registered('Team Treehouse reports that email address is taken');
      if (r.json?.success === true) return notRegistered('Team Treehouse reports this email is available');
      if (r.json?.organization_email === true) return unknown('Team Treehouse handles this organization domain separately and gave no personal-account verdict');
      return unknown('unexpected response from Team Treehouse');
    },
  },
  {
    key: 'xda', service: 'XDA Developers', domain: 'xda-developers.com', url: 'https://www.xda-developers.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://www.xda-developers.com/check-user-exists/?email=${encodeURIComponent(email)}&subscribe=true`, { headers: { accept: 'application/json', referer: 'https://www.xda-developers.com/' } });
      const bl = blocked(r, 'XDA Developers');
      if (bl) return bl;
      if (r.json?.userExists === true) return registered('XDA Developers reports an account for this email');
      if (r.json?.userExists === false) return notRegistered('XDA Developers reports no account for this email');
      return unknown('unexpected response from XDA Developers');
    },
  },
  {
    key: 'howtogeek', service: 'How-To Geek', domain: 'howtogeek.com', url: 'https://www.howtogeek.com/', category: 'dev', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://www.howtogeek.com/check-user-exists/?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json, text/plain, */*', referer: 'https://www.howtogeek.com/' } });
      const bl = blocked(r, 'How-To Geek');
      if (bl) return bl;
      if (r.json?.userExists === true) return registered('How-To Geek reports an account for this email');
      if (r.json?.userExists === false) return notRegistered('How-To Geek reports no account for this email');
      return unknown('unexpected response from How-To Geek');
    },
  },

  /* ---------------------------------- gaming ----------------------------------- */
  {
    key: 'chess', service: 'Chess.com', domain: 'chess.com', url: 'https://www.chess.com/', category: 'gaming', confidence: 0.85,
    check: async (email, s) => {
      const g = await s.get(`https://www.chess.com/callback/email/available?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json', referer: 'https://www.chess.com/register', 'x-requested-with': 'XMLHttpRequest' } });
      if (g.json) {
        const taken = g.json.isEmailAvailable === false || /in use/i.test(String(g.json.reason || ''));
        const free = g.json.isEmailAvailable === true && !/in use/i.test(String(g.json.reason || ''));
        if (taken) return registered('Chess.com reports this email is already in use');
        if (free) return notRegistered('Chess.com reports this email is available');
      }
      if ([403, 429].includes(g.status)) return unknown(`Chess.com refused the check from this connection (HTTP ${g.status})`);
      const r = await s.postJson('https://www.chess.com/rpc/chesscom.authentication.v1.EmailValidationService/Validate', { email }, {
        headers: { accept: 'application/json, text/plain, */*', 'connect-protocol-version': '1', origin: 'https://www.chess.com', referer: 'https://www.chess.com/register' },
      });
      const bl = blocked(r, 'Chess.com');
      if (bl) return bl;
      if (r.json?.status === 'EMAIL_STATUS_TAKEN') return registered('Chess.com reports this email is already registered');
      if (r.json?.status === 'EMAIL_STATUS_AVAILABLE') return notRegistered('Chess.com reports this email is available');
      return unknown('unexpected response from Chess.com');
    },
  },
  {
    key: 'crazygames', service: 'CrazyGames', domain: 'crazygames.com', url: 'https://www.crazygames.com/', category: 'gaming', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=AIzaSyAkBGn9sKEUBSMQ9CTFyHHxXas0tdcpts8', { identifier: email, continueUri: 'https://www.crazygames.com/' }, { headers: { accept: 'application/json', origin: 'https://www.crazygames.com', referer: 'https://www.crazygames.com/' } });
      const bl = blocked(r, 'CrazyGames');
      if (bl) return bl;
      if (r.json?.registered === true) return registered('CrazyGames reports an account for this email');
      if (r.json?.registered === false) return notRegistered('CrazyGames reports no account for this email');
      return unknown(`CrazyGames returned an unexpected response${r.json?.error?.message ? ` (${r.json.error.message})` : ''}`);
    },
  },
  {
    key: 'medal', service: 'Medal.tv', domain: 'medal.tv', url: 'https://medal.tv/', category: 'gaming', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://medal.tv/api/users/email', { email }, { headers: { accept: 'application/json', origin: 'https://medal.tv', referer: 'https://medal.tv/' } });
      const bl = blocked(r, 'Medal.tv');
      if (bl) return bl;
      if (r.json?.valid !== true) return unknown('Medal.tv rejected the email as invalid');
      if (r.json?.exists === true) return registered('Medal.tv reports an account for this email');
      if (r.json?.exists === false) return notRegistered('Medal.tv reports no account for this email');
      return unknown('unexpected response from Medal.tv');
    },
  },
];
