import { UA, registered, notRegistered, unknown, blocked, rand, uuid } from '../account-kit.mjs';

/** Shopping, travel, productivity, finance and community-forum services. */
export const MISC_SITES = [
  {
    key: 'eventbrite', service: 'Eventbrite', domain: 'eventbrite.com', url: 'https://www.eventbrite.com/', category: 'shopping', confidence: 0.8,
    check: async (email, s) => {
      await s.get('https://www.eventbrite.com/', { headers: { accept: 'text/html' } });
      const csrf = s.cookie('csrftoken');
      if (!csrf) return unknown('Eventbrite did not provide a CSRF cookie');
      const r = await s.postJson('https://www.eventbrite.com/api/v3/users/lookup/', { email }, {
        headers: { accept: 'application/json', referer: 'https://www.eventbrite.com/signin/', 'x-requested-with': 'XMLHttpRequest', origin: 'https://www.eventbrite.com', 'x-csrftoken': csrf },
      });
      const bl = blocked(r, 'Eventbrite');
      if (bl) return bl;
      if (r.json?.exists === true) return registered(`Eventbrite reports an account for this email${r.json.sign_in_methods?.length ? ` (sign-in: ${r.json.sign_in_methods.join(', ')})` : ''}`);
      if (r.json?.exists === false) return notRegistered('Eventbrite reports no account for this email');
      return unknown(`Eventbrite returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'freelancer', service: 'Freelancer', domain: 'freelancer.com', url: 'https://www.freelancer.com/', category: 'shopping', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://www.freelancer.com/api/users/0.1/users/check?compact=true&new_errors=true', { user: { email } }, {
        headers: { accept: 'application/json, text/plain, */*', origin: 'https://www.freelancer.com', referer: 'https://www.freelancer.com/' },
      });
      if (r.status === 409 && /EMAIL_ALREADY_IN_USE/i.test(r.body)) return registered('Freelancer reports this email is already in use');
      if (r.status === 200) return notRegistered('Freelancer reports this email is available');
      const bl = blocked(r, 'Freelancer');
      return bl || unknown(`Freelancer returned HTTP ${r.status} without an email verdict`);
    },
  },
  {
    key: 'vrbo', service: 'Vrbo', domain: 'vrbo.com', url: 'https://www.vrbo.com/', category: 'travel', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://www.vrbo.com/auth/aam/v3/status', { emailAddress: email }, { headers: { accept: 'application/json', origin: 'https://www.vrbo.com', 'x-homeaway-site': 'vrbo', referer: 'https://www.vrbo.com/' } });
      const bl = blocked(r, 'Vrbo');
      if (bl) return bl;
      const kind = Array.isArray(r.json?.authType) ? r.json.authType[0] : r.json?.authType;
      if (kind === 'LOGIN_UMS') return registered('Vrbo reports an account for this email');
      if (kind === 'SIGNUP') return notRegistered('Vrbo reports no account for this email');
      return unknown('unexpected response from Vrbo');
    },
  },
  {
    key: 'skyscanner', service: 'Skyscanner', domain: 'skyscanner.net', url: 'https://www.skyscanner.net/', category: 'travel', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://mobile.ds.skyscanner.net/g/traveller-auth-service/accounts/v2/search', { email }, {
        headers: {
          accept: 'application/json', origin: 'https://www.skyscanner.net', 'x-skyscanner-client': 'skyscanner_android_app', 'x-skyscanner-client-version': '7.198',
          'x-skyscanner-client-type': 'net.skyscanner.android.main', 'x-skyscanner-authenticated': 'false', 'x-skyscanner-device-os-type': 'Android',
          'x-skyscanner-device-os-version': '11', 'x-skyscanner-device': 'Android-phone', 'x-skyscanner-device-class': 'phone',
          'x-skyscanner-client-network-type': 'WIFI', 'x-skyscanner-currency': 'USD', 'x-skyscanner-locale': 'en-US', 'x-skyscanner-market': 'US',
        }, ua: 'Skyscanner/7.198 (Android 11; Mobile)',
      });
      if (r.status === 200) {
        if (Array.isArray(r.json?.providers) && r.json.providers.length > 0) return registered('Skyscanner reports an account for this email');
        return unknown('Skyscanner returned 200 without a providers array');
      }
      if (r.status === 404 && (r.json?.code === 404 || /Not Found/i.test(r.json?.message || ''))) return notRegistered('Skyscanner reports no account for this email');
      const bl = blocked(r, 'Skyscanner');
      return bl || unknown('unexpected response from Skyscanner');
    },
  },
  {
    key: 'polarsteps', service: 'Polarsteps', domain: 'polarsteps.com', url: 'https://www.polarsteps.com/', category: 'travel', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://www.polarsteps.com/api/users/validation/unique', { field: 'email', value: email }, {
        headers: {
          accept: 'application/json', 'polarsteps-api-version': '73', 'polarsteps-user-language': 'en-US', 'polarsteps-app-version-code': '2000010449',
          'polarsteps-app-version': '10.6.0', 'polarsteps-device-platform': '1', 'polarsteps-device-id': rand(16), 'polarsteps-device-name': 'Samsung%20SM-G973F',
          origin: 'https://www.polarsteps.com', referer: 'https://www.polarsteps.com/',
        }, ua: 'Polarsteps/10.6.0 (com.polarsteps; build:2000010449; Android 33)',
      });
      const bl = blocked(r, 'Polarsteps');
      if (bl) return bl;
      if (r.json?.is_unique === false) return registered('Polarsteps reports this email is already in use');
      if (r.json?.is_unique === true) return notRegistered('Polarsteps reports this email is available');
      return unknown('unexpected response from Polarsteps');
    },
  },
  {
    key: 'rappi', service: 'Rappi', domain: 'rappi.com', url: 'https://www.rappi.com/', category: 'shopping', confidence: 0.75,
    check: async (email, s) => {
      const ts = String(Date.now());
      const r = await s.postJson('https://services.rappi.com.ar/api/rocket/user/account/check-email', { email }, {
        headers: {
          accept: 'application/json', user_id: '', custom_country_code: 'AR', deviceid: rand(16), 'app-version': '88721', 'app-version-name': '8.35.20260724-88721',
          'store-platform': 'google', 'amplitude-session-id': ts, timestamp: ts, request_timestamp: ts, language: 'en', 'country-code': 'AR', fp_dp_id: '3703578013',
          origin: 'https://www.rappi.com', referer: 'https://www.rappi.com/',
        }, ua: UA.android,
      });
      const bl = blocked(r, 'Rappi');
      if (bl) return bl;
      if (r.json?.exists === true) return registered('Rappi reports an account for this email');
      if (r.json?.exists === false) return notRegistered('Rappi reports no account for this email');
      return unknown('unexpected response from Rappi');
    },
  },
  {
    key: 'tatacliq', service: 'Tata CLiQ', domain: 'tatacliq.com', url: 'https://www.tatacliq.com/', category: 'shopping', confidence: 0.75,
    check: async (email, s) => {
      const r = await s.postJson('https://api.tatadigital.com/api/v2/sso/check-email', { email, sendOtp: false }, {
        headers: { accept: 'application/json', client_id: 'TATACLIQ-ANDROID-APP', appversion: '103.22.0', appplatform: 'android', origin: 'https://www.tatacliq.com', referer: 'https://www.tatacliq.com/' }, ua: 'okhttp/5.2.0',
      });
      const bl = blocked(r, 'Tata CLiQ');
      if (bl) return bl;
      const b = r.json || {};
      if (b.userType === 'existing' || b.userType === 'migrated' || b.emailEnrolled === true) return registered(`Tata CLiQ reports an account for this email${b.userType ? ` (${b.userType})` : ''}`);
      if (b.userType === 'new' || b.message === 'User is not found') return notRegistered('Tata CLiQ reports no account for this email');
      return unknown('unexpected response from Tata CLiQ');
    },
  },
  {
    key: 'tindie', service: 'Tindie', domain: 'tindie.com', url: 'https://www.tindie.com/', category: 'shopping', confidence: 0.8,
    check: async (email, s) => {
      const signup = 'https://www.tindie.com/accounts/signup/';
      const landing = await s.get(signup, { headers: { accept: 'text/html' } });
      const csrf = s.cookie('csrftoken');
      if (!csrf) { const bl = blocked(landing, 'Tindie'); return bl || unknown('Tindie did not provide a CSRF token'); }
      const r = await s.postForm('https://www.tindie.com/accounts/check_email/', { email }, { headers: { accept: 'application/json', referer: signup, origin: 'https://www.tindie.com', 'x-csrftoken': csrf } });
      const bl = blocked(r, 'Tindie');
      if (bl) return bl;
      const b = r.json || {};
      if (b.valid === false && (b.errors || []).includes('Email already registered!')) return registered('Tindie reports this email is already registered');
      if (b.valid === true && Array.isArray(b.errors) && b.errors.length === 0) return notRegistered('Tindie reports this email is available');
      if (Array.isArray(b.errors) && b.errors.length) return unknown(`Tindie: ${b.errors[0]}`);
      return unknown('unexpected response from Tindie');
    },
  },
  {
    key: 'trocvelo', service: 'Troc-Vélo', domain: 'troc-velo.com', url: 'https://www.troc-velo.com/', category: 'shopping', confidence: 0.7,
    check: async (email, s) => {
      const page = await s.get('https://www.troc-velo.com/fr-fr/creation-de-compte/particulier', { headers: { accept: 'text/html' } });
      const text = page.body.replace(/\\"/g, '"');
      const m = text.match(/"apiCsrfToken"\s*:\s*"([^"]+)".*?"routeIdentifier"\s*:\s*"([^"]+)".*?"clientIp"\s*:\s*"([^"]+)"/);
      if (!m) { const bl = blocked(page, 'Troc-Vélo'); return bl || unknown('Troc-Vélo did not expose its registration token'); }
      const encoded = m[1].slice(24, -48);
      const token = Buffer.from(encoded + '='.repeat((4 - (encoded.length % 4)) % 4), 'base64url').toString('utf8');
      const r = await s.postJson('https://api.troc-velo.com/api/users/check_email', { email }, {
        headers: { accept: 'application/json, text/plain, */*', origin: 'https://www.troc-velo.com', referer: 'https://www.troc-velo.com/', 'token-signature': token, 'route-identifier': m[2], 'ip-forward': m[3] },
      });
      const bl = blocked(r, 'Troc-Vélo');
      if (bl) return bl;
      if (r.json?.exists === true) return registered('Troc-Vélo reports an account for this email');
      if (r.json?.exists === false) return notRegistered('Troc-Vélo reports no account for this email');
      return unknown('unexpected response from Troc-Vélo');
    },
  },
  {
    key: 'startme', service: 'start.me', domain: 'start.me', url: 'https://start.me/', category: 'productivity', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.get(`https://start.me/users/check_email?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json', referer: 'https://start.me/users/sign_up' } });
      const bl = blocked(r, 'start.me');
      if (bl) return bl;
      if (r.json?.exists === true) return registered(`start.me reports an account for this email${r.json.locked ? ' (locked)' : ''}`);
      if (r.json?.exists === false) return notRegistered('start.me reports no account for this email');
      return unknown('unexpected response from start.me');
    },
  },
  {
    key: 'anydo', service: 'Any.do', domain: 'any.do', url: 'https://www.any.do/', category: 'productivity', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://sm-prod2.any.do/check_email', { email }, { headers: { accept: 'application/json', origin: 'https://desktop.any.do', referer: 'https://desktop.any.do/' } });
      const bl = blocked(r, 'Any.do');
      if (bl) return bl;
      const b = r.json || {};
      if (!('use_captcha' in b)) return unknown('Any.do is limiting this connection and answers no for everyone right now');
      if (b.user_exists === true) return registered('Any.do reports an account for this email');
      if (b.user_exists === false) return notRegistered('Any.do reports no account for this email');
      return unknown('unexpected response from Any.do');
    },
  },
  {
    key: 'notion', service: 'Notion', domain: 'notion.so', url: 'https://www.notion.so/', category: 'productivity', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://www.notion.so/api/v3/getLoginOptions', { email }, { headers: { accept: 'application/json', origin: 'https://www.notion.so', referer: 'https://www.notion.so/login' } });
      const bl = blocked(r, 'Notion');
      if (bl) return bl;
      if (typeof r.json?.hasAccount === 'boolean') {
        return r.json.hasAccount ? registered('Notion reports an account for this email') : notRegistered('Notion reports no account for this email');
      }
      if (r.status === 400 || r.json?.name === 'UserValidationError') return unknown('Notion rejected the email-only lookup (UserValidationError) — it no longer answers unknown-account queries');
      return unknown('unexpected response from Notion');
    },
  },
  {
    key: 'screener', service: 'Screener.in', domain: 'screener.in', url: 'https://www.screener.in/', category: 'finance', confidence: 0.8,
    check: async (email, s) => {
      const url = 'https://www.screener.in/register/';
      const page = await s.get(url, { headers: { accept: 'text/html' } });
      const csrf = page.body.match(/name="csrfmiddlewaretoken" value="([^"]+)"/)?.[1];
      const token = page.body.match(/name="token" value="([^"]+)"/)?.[1];
      if (!csrf || !token) { const bl = blocked(page, 'Screener.in'); return bl || unknown('Screener.in did not provide signup tokens'); }
      const r = await s.postForm(url, { csrfmiddlewaretoken: csrf, next: '', token, email, email2: email, password: '' }, { headers: { accept: 'text/html', origin: 'https://www.screener.in', referer: url } });
      const bl = blocked(r, 'Screener.in');
      if (bl) return bl;
      if (r.body.includes('User account with this Email already exists')) return registered('Screener.in reports an account with this email already exists');
      if (/This field is required\./.test(r.body)) return notRegistered('Screener.in reports this email is available (only a required field is missing)');
      return unknown('unexpected response from Screener.in');
    },
  },
  {
    key: 'secondline', service: 'AutoBizLine', domain: 'autobizline.com', url: 'https://autobizline.com/', category: 'other', confidence: 0.7,
    check: async (email, s) => {
      const r = await s.postForm('https://autobizline.com/secondline/user/has_user/', {
        api_token: 'S(FNMSLDFKSD)FLKSlsdflkladf09asdfsafdasdf90123iksf=!@*#', from_channel: 'android', device_id: uuid(), user_number: email,
      }, { headers: { accept: 'application/json' }, ua: UA.okhttp10 });
      const bl = blocked(r, 'AutoBizLine');
      if (bl) return bl;
      const b = r.json || {};
      if (b.result === 'success') {
        if (b.has_user === 'yes' || b.has_account === 'yes') return registered('AutoBizLine reports an account for this email');
        if (b.has_user === 'no' && b.has_account === 'no') return notRegistered('AutoBizLine reports no account for this email');
      }
      return unknown('unexpected response from AutoBizLine');
    },
  },
  {
    key: 'biosmods', service: 'BIOS-Mods forum', domain: 'bios-mods.com', url: 'https://bios-mods.com/forum/', category: 'other', confidence: 0.7,
    check: (email, s) => mybbCheck('https://bios-mods.com/forum', 'BIOS-Mods forum', email, s),
  },
  {
    key: 'clashfarmer', service: 'ClashFarmer forum', domain: 'clashfarmer.com', url: 'https://www.clashfarmer.com/forum/', category: 'other', confidence: 0.7,
    check: (email, s) => mybbCheck('https://www.clashfarmer.com/forum', 'ClashFarmer forum', email, s),
  },
  {
    key: 'onlinesequencer', service: 'Online Sequencer forum', domain: 'onlinesequencer.net', url: 'https://onlinesequencer.net/forum', category: 'other', confidence: 0.7,
    check: (email, s) => mybbCheck('https://onlinesequencer.net/forum', 'Online Sequencer forum', email, s),
  },
];

async function mybbCheck(forum, label, email, s) {
  const page = await s.get(`${forum}/member.php`, { headers: { accept: 'text/html' } });
  const key = page.body.match(/my_post_key = "([^"]+)"/)?.[1];
  if (!key) { const bl = blocked(page, label); return bl || unknown(`${label} did not expose its form key`); }
  const r = await s.postForm(`${forum}/xmlhttp.php?action=email_availability`, { email, my_post_key: key }, {
    headers: { accept: '*/*', 'x-requested-with': 'XMLHttpRequest', referer: `${forum}/member.php`, origin: new URL(forum).origin },
  });
  const bl = blocked(r, label);
  if (bl) return bl;
  const t = r.body.trim().replace(/^"|"$/g, '');
  if (/already in use by another member/i.test(r.body)) return registered(`${label} reports this email is already in use by another member`);
  if (t === 'true') return notRegistered(`${label} reports this email is available`);
  return unknown(`unexpected response from ${label}`);
}
