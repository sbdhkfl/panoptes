import { UA, registered, notRegistered, unknown, blocked, rand } from '../account-kit.mjs';

/** Learning, media, music, news and sport services. */
export const MEDIA_SITES = [
  /* --------------------------------- learning ---------------------------------- */
  {
    key: 'duolingo', service: 'Duolingo', domain: 'duolingo.com', url: 'https://www.duolingo.com/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://www.duolingo.com/2017-06-30/users?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json', referer: 'https://www.duolingo.com/', origin: 'https://www.duolingo.com' } });
      const bl = blocked(r, 'Duolingo');
      if (bl) return bl;
      const users = r.json?.users;
      if (Array.isArray(users)) {
        if (users.length > 0) return registered(`Duolingo reports an account for this email${users[0]?.username ? ` (@${users[0].username})` : ''}`);
        return notRegistered('Duolingo reports no account for this email');
      }
      return unknown('unexpected response from Duolingo');
    },
  },
  {
    key: 'coursera', service: 'Coursera', domain: 'coursera.org', url: 'https://www.coursera.org/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson(`https://www.coursera.org/api/userAccounts.v1?action=getLoginMethods&email=${encodeURIComponent(email)}`, {}, {
        headers: { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest', 'x-coursera-application': 'front-page', origin: 'https://www.coursera.org', referer: 'https://www.coursera.org/?authMode=signup' },
      });
      const bl = blocked(r, 'Coursera');
      if (bl) return bl;
      const methods = r.json?.loginMethods;
      if (!Array.isArray(methods)) return unknown('unexpected response from Coursera');
      if (methods.length) return registered(`Coursera reports an account for this email (login methods: ${methods.join(', ')})`);
      return notRegistered('Coursera reports no account for this email');
    },
  },
  {
    key: 'classdojo', service: 'ClassDojo', domain: 'classdojo.com', url: 'https://www.classdojo.com/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://api.classdojo.com/api/user/emailValidation/${encodeURIComponent(email)}?skipDomainValidation=false`, {
        headers: {
          accept: 'application/json', 'x-client-identifier': 'Android', 'x-client-version': '8.80.0', 'x-sign-attachment-urls': 'true',
          'x-client-os-version': '33', 'x-device-id': 'fb125fbaf088ff2d', 'x-client-language': 'en-US', 'x-rn-request': 'true',
        },
      });
      const bl = blocked(r, 'ClassDojo');
      if (bl) return bl;
      if (r.json?.isAvailableForSignUp === false) return registered(`ClassDojo reports this email is already in use${r.json.entityType ? ` (${r.json.entityType})` : ''}`);
      if (r.json?.isAvailableForSignUp === true) return notRegistered('ClassDojo reports this email is available');
      return unknown('unexpected response from ClassDojo');
    },
  },
  {
    key: 'cakeapp', service: 'Cake (language app)', domain: 'mycake.me', url: 'https://mycake.me/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const q = new URLSearchParams({ timezone: '330', lang: 'en', languageToLearn: 'en', appVersion: '6.8.0', os: 'android', osVersion: '11', email });
      const r = await s.get(`https://api.cakeapp.me/gw/auth/email/validate?${q.toString()}`, { accept: 'application/json', ua: UA.okhttp });
      const bl = blocked(r, 'Cake');
      if (bl) return bl;
      if (r.json?.result === 'SUCCESS') {
        const d = r.json.data || {};
        if (d.hasError === false) return notRegistered('Cake reports this email is available');
        if (d.hasError === true && d.errorType === 'DUPLICATED') return registered('Cake reports this email is already registered');
      }
      return unknown('unexpected response from Cake');
    },
  },
  {
    key: 'aslbloom', service: 'ASL Bloom', domain: 'aslbloom.com', url: 'https://aslbloom.com/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://app.aslbloom.com/api/searchForUser', { email }, { headers: { accept: 'application/json, text/plain, */*' }, ua: UA.okhttp });
      const bl = blocked(r, 'ASL Bloom');
      if (bl) return bl;
      if (r.json?.foundUser === 'YES') return registered('ASL Bloom reports an account for this email');
      if (r.json?.foundUser === 'NO') return notRegistered('ASL Bloom reports no account for this email');
      return unknown('unexpected response from ASL Bloom');
    },
  },
  {
    key: 'diigo', service: 'Diigo', domain: 'diigo.com', url: 'https://www.diigo.com/', category: 'learning', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.get(`https://www.diigo.com/user_mana2/check_email?email=${encodeURIComponent(email)}`, { headers: { referer: 'https://www.diigo.com/sign-up?plan=free', 'x-requested-with': 'XMLHttpRequest', accept: '*/*' } });
      const bl = blocked(r, 'Diigo');
      if (bl) return bl;
      const t = r.body.trim();
      if (t === '0') return registered('Diigo reports an account for this email');
      if (t === '1') return notRegistered('Diigo reports no account for this email');
      return unknown('unexpected response from Diigo');
    },
  },
  {
    key: 'annaabi', service: 'Annaabi', domain: 'annaabi.ee', url: 'https://annaabi.ee/', category: 'learning', confidence: 0.75,
    check: async (email, s) => {
      const q = new URLSearchParams({ go: '1', emailcheck: email });
      const r = await s.get(`https://annaabi.ee/register.php?${q.toString()}`, { headers: { referer: 'https://annaabi.ee/register.php', accept: 'text/html' } });
      if (/challenge/i.test(r.headers['cf-mitigated'] || '')) return unknown('Annaabi is behind a Cloudflare challenge');
      if (r.status !== 200) { const bl = blocked(r, 'Annaabi'); return bl || unknown(`Annaabi returned HTTP ${r.status}`); }
      const taken = r.body.includes('value="2" id="psemail"') && r.body.includes('Sellise emailiga kasutaja on juba registreerinud');
      const available = r.body.includes('value="1" id="psemail"') && r.body.includes('See email on vaba');
      if (taken !== available) return taken ? registered('Annaabi reports this email is already registered') : notRegistered('Annaabi reports this email is available');
      return unknown('unexpected response from Annaabi');
    },
  },

  /* ---------------------------------- music ------------------------------------ */
  {
    key: 'deezer', service: 'Deezer', domain: 'deezer.com', url: 'https://www.deezer.com/', category: 'music', confidence: 0.8,
    check: async (email, s) => {
      const headers = { accept: '*/*', 'content-type': 'text/plain;charset=UTF-8', origin: 'https://account.deezer.com', referer: 'https://account.deezer.com/' };
      const hs = await s.request('https://www.deezer.com/ajax/gw-light.php?method=deezer.getUserData&input=3&api_version=1.0&api_token=', { method: 'POST', body: JSON.stringify({ APP_NAME: 'Deezer' }), headers });
      const bl = blocked(hs, 'Deezer');
      if (bl) return bl;
      const token = hs.json?.results?.checkForm;
      if (!token) return unknown('Deezer did not expose its API token');
      const q = new URLSearchParams({ method: 'user_checkRegisterConstraints', input: '3', api_version: '1.0', api_token: token });
      const r = await s.request(`https://www.deezer.com/ajax/gw-light.php?${q.toString()}`, { method: 'POST', body: JSON.stringify({ APP_NAME: 'Deezer', EMAIL: email }), headers });
      const bl2 = blocked(r, 'Deezer');
      if (bl2) return bl2;
      const results = r.json?.results;
      if (!results || typeof results !== 'object' || !('errors' in results)) return unknown('unexpected response from Deezer');
      const err = results.errors?.email?.error;
      if (err === 'email_already_used') return registered('Deezer reports this email is already used by an account');
      if (err === 'profile_incomplete') return registered('Deezer reports an unfinished account for this email');
      if (!err) return notRegistered('Deezer reports this email is available');
      return unknown(`Deezer returned an unexpected error (${err})`);
    },
  },
  {
    key: 'jiosaavn', service: 'JioSaavn', domain: 'jiosaavn.com', url: 'https://www.jiosaavn.com/', category: 'music', confidence: 0.75,
    check: async (email, s) => {
      const body = {
        cc: '', dolby_support: 'false', r_device: 'true', r_device_flow: 'ir:,su,idr,', app_version: '10.7.1', _marker: '0', ctx: 'android', tz: 'UTC',
        api_version: '4', manufacturer: 'Google', provider_state: 'checking', readable_version: '10.7.1', build: 'TP1A.220624.021', v: '548',
        _format: 'json', is_jio_user: 'false', model: 'Pixel 6', __call: 'user.isRegisteredEmail', network_subtype: '', state: 'logout',
        network_type: 'WIFI', email,
      };
      const r = await s.postForm('https://www.saavn.com/api.php', body, { headers: { accept: 'application/json' }, ua: UA.android });
      const bl = blocked(r, 'JioSaavn');
      if (bl) return bl;
      if (r.json?.status === true) return registered('JioSaavn reports this email is already registered');
      if (r.json?.status === false) return notRegistered('JioSaavn reports this email is not registered');
      return unknown('unexpected response from JioSaavn');
    },
  },
  {
    key: 'mixcloud', service: 'Mixcloud', domain: 'mixcloud.com', url: 'https://www.mixcloud.com/', category: 'music', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://app.mixcloud.com/authentication/email-register/', { email, username: 'you_ar3_al0n3_fight', password: '', ch: 'y' }, {
        headers: { accept: 'application/json, text/plain, */*', 'x-requested-with': 'XMLHttpRequest', 'x-mixcloud-platform': 'www', origin: 'https://www.mixcloud.com', referer: 'https://www.mixcloud.com/' },
      });
      const bl = blocked(r, 'Mixcloud');
      if (bl) return bl;
      if (r.status !== 200) return unknown(`Mixcloud returned HTTP ${r.status}`);
      const errors = r.json?.data?.$errors || {};
      const emailErrors = errors.email || [];
      if (emailErrors.some((e) => /already in use/i.test(String(e)))) return registered('Mixcloud reports this email is already in use');
      if (Object.keys(errors).length && !emailErrors.length) return notRegistered('Mixcloud reports the email is free (other fields rejected)');
      return unknown('unexpected response from Mixcloud');
    },
  },
  {
    key: 'smule', service: 'Smule', domain: 'smule.com', url: 'https://www.smule.com/', category: 'music', confidence: 0.75,
    check: async (email, s) => {
      const page = await s.get('https://www.smule.com/user/check_email', { headers: { accept: 'text/html' } });
      const token = page.body.match(/name="csrf-param" \/>\s*<meta content="([^"]+)"/)?.[1] || page.body.match(/<meta[^>]*name="csrf-token"[^>]*content="([^"]+)"/)?.[1];
      if (!token) { const bl = blocked(page, 'Smule'); return bl || unknown('Smule did not provide a CSRF token'); }
      const r = await s.postForm('https://www.smule.com/user/check_email', { email }, { headers: { accept: 'application/json', 'x-csrf-token': token, origin: 'https://www.smule.com', referer: 'https://www.smule.com/user/check_email' } });
      const bl = blocked(r, 'Smule');
      if (bl) return bl;
      const v = String(r.json?.email);
      if (v === 'True' || v === 'true') return registered('Smule reports this email is already registered');
      if (v === 'False' || v === 'false') return notRegistered('Smule reports this email is available');
      return unknown('unexpected response from Smule');
    },
  },
  {
    key: 'myanimelist', service: 'MyAnimeList', domain: 'myanimelist.net', url: 'https://myanimelist.net/', category: 'media', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postForm('https://myanimelist.net/signup/email/validate', { email }, {
        headers: { accept: 'application/json, text/plain, */*', 'x-requested-with': 'XMLHttpRequest', origin: 'https://myanimelist.net', referer: 'https://myanimelist.net/register.php?' },
      });
      const bl = blocked(r, 'MyAnimeList');
      if (bl) return bl;
      const errors = r.json?.errors || [];
      if (errors.some((e) => /already have an account/i.test(String(e?.message || '')))) return registered('MyAnimeList reports an account already exists for this email');
      if (Array.isArray(r.json?.data) && r.json.data.length === 0) return notRegistered('MyAnimeList reports this email is available');
      return unknown('unexpected response from MyAnimeList');
    },
  },
  {
    key: 'justwatch', service: 'JustWatch', domain: 'justwatch.com', url: 'https://www.justwatch.com/', category: 'media', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=AIzaSyDv6JIzdDvbTBS-JWdR4Kl22UvgWGAyuo8', { identifier: email, continueUri: 'https://www.justwatch.com/' }, {
        headers: { accept: 'application/json', 'x-client-version': 'Chrome/JsCore/10.14.1/FirebaseCore-web', origin: 'https://www.justwatch.com', referer: 'https://www.justwatch.com/' },
      });
      const bl = blocked(r, 'JustWatch');
      if (bl) return bl;
      if (r.json?.registered === true) return registered('JustWatch reports an account for this email');
      if (r.json?.registered === false) return notRegistered('JustWatch reports no account for this email');
      return unknown(`JustWatch returned an unexpected response${r.json?.error?.message ? ` (${r.json.error.message})` : ''}`);
    },
  },
  {
    key: 'komoot', service: 'Komoot', domain: 'komoot.com', url: 'https://www.komoot.com/', category: 'media', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://www.komoot.com/v1/signin', { email, reason: 'header', new_tab: false }, {
        headers: { accept: 'application/json, text/plain, */*', origin: 'https://www.komoot.com', referer: 'https://www.komoot.com/signin?referrer=www.google.com&reason=header' },
      });
      const bl = blocked(r, 'Komoot');
      if (bl) return bl;
      if (r.json?.type === 'login') return registered('Komoot reports an existing account for this email');
      if (r.json?.type === 'register') return notRegistered('Komoot reports no account for this email');
      return unknown('unexpected response from Komoot');
    },
  },
  {
    key: 'sunnxt', service: 'Sun NXT', domain: 'sunnxt.com', url: 'https://www.sunnxt.com/', category: 'media', confidence: 0.75,
    check: async (email, s) => {
      const q = new URLSearchParams({ userid: email, partner_id: '', source: '' });
      const r = await s.get(`https://api.sunnxt.com/user/v2/userAccountStatus/?${q.toString()}`, {
        headers: {
          accept: 'application/json', clientkey: '1bd3195692e434d1ad72ad4db17e7b00841d6ef0f16616cfe33d8bb2e5a719e3', contentlanguage: 'english',
          'x-myplex-platform': 'android', appversion: '200380', 'x-myplex-maturity-level': '', 'x-ucv': '5',
        }, ua: UA.android,
      });
      const bl = blocked(r, 'Sun NXT');
      if (bl) return bl;
      if (r.json?.status === 'SUCCESS') {
        if (r.json.user_available === false) return notRegistered('Sun NXT reports no account for this email');
        if (r.json.user_available === true) return registered(`Sun NXT reports an account for this email${r.json.subscription_status !== undefined ? ` (subscription: ${r.json.subscription_status})` : ''}`);
      }
      return unknown('unexpected response from Sun NXT');
    },
  },
  {
    key: 'girlslife', service: 'GirlsLife', domain: 'girlslife.com', url: 'https://girlslife.com/', category: 'media', confidence: 0.75,
    check: async (email, s) => {
      const url = 'https://girlslife.com/register/';
      const page = await s.get(url, { headers: { accept: 'text/html', origin: 'https://girlslife.com', referer: url } });
      const nonce = page.body.match(/name="_wpnonce" value="([^"]+)"/)?.[1];
      if (!nonce) { const bl = blocked(page, 'GirlsLife'); return bl || unknown('GirlsLife did not provide a signup nonce'); }
      const r = await s.postForm(url, {
        'user_email-291233': email, 'user_password-291233': '', 'confirm_user_password-291233': '', 'birth_date-291233': '',
        'streetaddress-291233': 'Miami-1', 'zip_code-291233': '6281', form_id: '291233', um_request: '', _wpnonce: nonce, _wp_http_referer: '/register/',
      }, { headers: { accept: 'text/html', origin: 'https://girlslife.com', referer: url } });
      const bl = blocked(r, 'GirlsLife');
      if (bl) return bl;
      if (r.body.includes('The email you entered is incorrect')) return registered('GirlsLife reports this email is already registered');
      if (r.body.includes('Password is required')) return notRegistered('GirlsLife reports this email is available (password missing)');
      return unknown('unexpected response from GirlsLife');
    },
  },

  /* ----------------------------------- news ------------------------------------ */
  {
    key: 'nytimes', service: 'The New York Times', domain: 'nytimes.com', url: 'https://www.nytimes.com/', category: 'news', confidence: 0.8,
    check: async (email, s) => {
      const loginUrl = 'https://myaccount.nytimes.com/auth/enter-email?response_type=cookie&client_id=vi&redirect_uri=https%3A%2F%2Fwww.nytimes.com';
      const page = await s.get(loginUrl, { headers: { accept: 'text/html' } });
      const raw = page.body.match(/authToken(?:&quot;|"|\\")\s*:\s*(?:&quot;|"|\\")([^&"\\]+)/)?.[1];
      if (!raw) { const bl = blocked(page, 'NYTimes'); return bl || unknown('NYTimes did not expose an auth token'); }
      const token = raw.replace(/&amp;/g, '&');
      const r = await s.postJson('https://myaccount.nytimes.com/svc/lire_ui/authorize-email/check', {
        email, abraTests: '{"AUTH_new_regilite_flow":"1_Variant","AUTH_FORGOT_PASS_LIRE":"1_Variant"}', auth_token: token, form_view: 'enterEmail', environment: 'production',
      }, { headers: { accept: 'application/json', 'req-details': '[[it:lui]]', origin: 'https://myaccount.nytimes.com', referer: loginUrl } });
      const bl = blocked(r, 'NYTimes');
      if (bl) return bl;
      const data = r.json?.data || {};
      const action = data.further_action;
      if (action === 'show-login') return registered('NYTimes reports an existing account for this email');
      if (action === 'show-new-regilite') return registered('NYTimes reports an account without a password for this email');
      if (action === 'show-welcome-back') return registered(`NYTimes reports an account for this email (SSO${data.provider ? `: ${data.provider}` : ''})`);
      if (action === 'show-register') return notRegistered('NYTimes reports this email is not registered');
      return unknown('unexpected response from NYTimes');
    },
  },
  {
    key: 'foxnews', service: 'Fox News', domain: 'foxnews.com', url: 'https://www.foxnews.com/', category: 'news', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://id.fox.com/status/v2/status', { email }, { headers: { accept: 'application/json', origin: 'https://auth.fox.com', referer: 'https://auth.fox.com/', 'x-api-key': '049f8b7844b84b9cb5f830f28f08648c' } });
      const bl = blocked(r, 'Fox News');
      if (bl) return bl;
      if (r.json?.found === true) return registered('Fox News reports an account for this email');
      if (r.json?.found === false) return notRegistered('Fox News reports no account for this email');
      return unknown('unexpected response from Fox News');
    },
  },
  {
    key: 'indiatimes', service: 'Times of India', domain: 'timesofindia.indiatimes.com', url: 'https://timesofindia.indiatimes.com/', category: 'news', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://jsso.indiatimes.com/sso/crossapp/identity/web/checkUserExists', { identifier: email }, {
        headers: { accept: 'application/json', sdkversion: '0.8.1', channel: 'toi', platform: 'WAP', origin: 'https://timesofindia.indiatimes.com', referer: 'https://timesofindia.indiatimes.com/' },
      });
      const bl = blocked(r, 'Times of India');
      if (bl) return bl;
      const st = r.json?.data?.status;
      if (st === 'VERIFIED_EMAIL') return registered('Times of India reports a verified account for this email');
      if (st === 'UNVERIFIED_EMAIL') return registered('Times of India reports an unverified account for this email');
      if (st === 'UNREGISTERED_EMAIL') return notRegistered('Times of India reports no account for this email');
      return unknown('unexpected response from Times of India');
    },
  },
  {
    key: 'aljazeera', service: 'Al Jazeera', domain: 'aljazeera.com', url: 'https://www.aljazeera.com/', category: 'news', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=AIzaSyDWz9TZvPscN7qFdG6z1bvLh98eXVBSUPM', { identifier: email, continueUri: 'https://www.aljazeera.com/account/sign-up' }, {
        headers: { accept: 'application/json', origin: 'https://www.aljazeera.com', referer: 'https://www.aljazeera.com/' },
      });
      const bl = blocked(r, 'Al Jazeera');
      if (bl) return bl;
      if (r.json?.registered === true) return registered('Al Jazeera reports an account for this email');
      if (r.json?.registered === false) return notRegistered('Al Jazeera reports no account for this email');
      return unknown('unexpected response from Al Jazeera');
    },
  },
  {
    key: 'flipboard', service: 'Flipboard', domain: 'flipboard.com', url: 'https://flipboard.com/', category: 'news', confidence: 0.8,
    check: async (email, s) => {
      const q = new URLSearchParams({
        email, ver: '4.3.56.5508', device: 'aphone-google-pixel-30', locale: 'en_US', lang: 'en', locale_cg: 'en_US', screensize: '6.0', app: 'flipboard',
        udid: '8610cbecde6c89b6b0cb5449f2cd9f13d1cba8f4', tuuid: '52987290-d242-48a8-b10c-7b87fd8c7424',
      });
      const r = await s.get(`https://fbprod.flipboard.com/v1/flipboard/checkEmail/0?${q.toString()}`, { headers: { accept: 'application/json' } });
      const bl = blocked(r, 'Flipboard');
      if (bl) return bl;
      const b = r.json || {};
      if (b.success === true && b.errorcode === 3109) return registered('Flipboard reports an account for this email');
      if (b.success === true && b.errorcode === 3108) return notRegistered('Flipboard reports no account for this email');
      if (b.success === true && b.valid === true && b.errorcode == null && b.code === 200) return notRegistered('Flipboard reports this email is available');
      return unknown('unexpected response from Flipboard');
    },
  },

  /* ------------------------------ sport & fitness ------------------------------ */
  {
    key: 'espn', service: 'ESPN', domain: 'espn.com', url: 'https://www.espn.com/', category: 'sport', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.postJson('https://registerdisney.go.com/jgc/v8/client/ESPN-ONESITE.WEB-PROD/guest-flow?langPref=en&feature=no-password-reuse', { email }, {
        headers: { accept: 'application/json', origin: 'https://cdn.registerdisney.go.com', referer: 'https://cdn.registerdisney.go.com/' },
      });
      const bl = blocked(r, 'ESPN');
      if (bl) return bl;
      const flow = r.json?.data?.guestFlow;
      if (flow === 'LOGIN_FLOW') return registered('ESPN reports an existing account for this email');
      if (flow === 'RECOVERY_FLOW') return registered('ESPN reports an account that has to be recovered');
      if (flow === 'REGISTRATION_FLOW') return notRegistered('ESPN reports no account for this email');
      return unknown('unexpected response from ESPN');
    },
  },
  {
    key: 'nba', service: 'NBA', domain: 'nba.com', url: 'https://www.nba.com/', category: 'sport', confidence: 0.8,
    check: async (email, s) => {
      const r = await s.postJson('https://identity.nba.com/api/v1/profile/registrationStatus', { email }, { headers: { accept: 'application/json', 'x-client-platform': 'web', origin: 'https://www.nba.com', referer: 'https://www.nba.com/' } });
      if (r.status === 200 && r.json?.status === 'success' && typeof r.json?.data?.isFull === 'boolean') {
        return registered(`NBA reports an account for this email (${r.json.data.isFull ? 'complete profile' : 'unfinished profile'})`);
      }
      if (r.status === 400) {
        const codes = r.json?.errorCodes || [];
        if (codes.includes('INVALID_PROFILE_STATUS') || /Profile not found/i.test(r.json?.data?.message || '')) return notRegistered('NBA reports no account for this email');
      }
      const bl = blocked(r, 'NBA');
      return bl || unknown('unexpected response from NBA');
    },
  },
  {
    key: 'myfitnesspal', service: 'MyFitnessPal', domain: 'myfitnesspal.com', url: 'https://www.myfitnesspal.com/', category: 'sport', confidence: 0.85,
    check: async (email, s) => {
      const r = await s.get(`https://www.myfitnesspal.com/api/idm/user-exists?email=${encodeURIComponent(email)}`, { headers: { accept: 'application/json, text/plain, */*', referer: 'https://www.myfitnesspal.com/account/create' } });
      const bl = blocked(r, 'MyFitnessPal');
      if (bl) return bl;
      if (r.json?.emailExists === true) return registered('MyFitnessPal reports an account for this email');
      if (r.json?.emailExists === false) return notRegistered('MyFitnessPal reports no account for this email');
      return unknown('unexpected response from MyFitnessPal');
    },
  },
  {
    key: 'fitnessblender', service: 'FitnessBlender', domain: 'fitnessblender.com', url: 'https://www.fitnessblender.com/', category: 'sport', confidence: 0.8,
    check: async (email, s) => {
      const headers = { accept: 'application/json, text/plain, */*', origin: 'https://www.fitnessblender.com', referer: 'https://www.fitnessblender.com/join', 'x-requested-with': 'XMLHttpRequest' };
      const init = await s.get('https://www.fitnessblender.com/', { headers });
      const bl = blocked(init, 'FitnessBlender');
      if (bl) return bl;
      const csrf = s.cookie('XSRF-TOKEN') || init.body.match(/csrfToken:\s*"([^"]+)"/)?.[1] || '';
      if (!csrf) return unknown('FitnessBlender did not provide a CSRF token');
      const r = await s.postJson('https://www.fitnessblender.com/api/v1/validate/unique-email', { email, force: 0 }, { headers: { ...headers, 'x-csrf-token': csrf } });
      if (r.status === 419) return unknown('FitnessBlender rejected the CSRF token (HTTP 419)');
      const bl2 = blocked(r, 'FitnessBlender');
      if (bl2) return bl2;
      const status = r.json?.status; const msg = String(r.json?.message || '').toLowerCase();
      if (status === 'error' && msg.includes('already registered')) return registered('FitnessBlender reports this email is already registered');
      if (status === 'success' && msg === 'ok') return notRegistered('FitnessBlender reports this email is available');
      return unknown('unexpected response from FitnessBlender');
    },
  },
  {
    key: 'besoccer', service: 'BeSoccer', domain: 'besoccer.com', url: 'https://www.besoccer.com/', category: 'sport', confidence: 0.75,
    check: async (email, s) => {
      const q = new URLSearchParams({
        key: 'b3fcd6725e03f4e5d588f6624cac5522', format: 'json', site: 'ResultadosAndroid', appCountry: '', lang: 'en-US', req: 'register', device: 'android',
        user: `scanner_user_${Math.floor(Math.random() * 9000000 + 1000000)}`, email, password: '',
      });
      const r = await s.get(`https://fast.okcats.com/scripts/api/api.php?${q.toString()}`, { headers: { accept: 'application/json' }, ua: UA.okhttp });
      const bl = blocked(r, 'BeSoccer');
      if (bl) return bl;
      const errors = r.json?.errors;
      if (!Array.isArray(errors)) return unknown('unexpected response from BeSoccer');
      const messages = errors.map((e) => e?.message || '').filter(Boolean);
      if (messages.some((m) => /email is already in use/i.test(m))) return registered('BeSoccer reports this email is already in use');
      if (messages.length && !messages.some((m) => /email/i.test(m))) return notRegistered('BeSoccer reports the email is free (other fields rejected)');
      return unknown('unexpected response from BeSoccer');
    },
  },
];
