import { httpGet } from './http.mjs';
import { TOOL_UA } from './http.mjs';

/**
 * Geolocation intelligence: coordinate parsing (DD / DMS), reverse geocoding (OSM
 * Nominatim), nearby POIs (Overpass), UTM conversion, solar ephemeris and shadow
 * estimation (sun angle at the photo timestamp — classic GEOINT photogrammetry).
 */

export const EARTH_R = 6371008.8;

export function parseCoords(text) {
  const s = String(text || '').trim();
  let m = /^(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)$/.exec(s);
  if (m) {
    const lat = Number(m[1]), lon = Number(m[2]);
    if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180) return { lat, lon };
    return null;
  }
  // DMS: 48°51'29.6"N 2°17'40.2"E
  const re = /(\d+(?:\.\d+)?)\s*°\s*(?:(\d+(?:\.\d+)?)\s*['′]\s*)?(?:(\d+(?:\.\d+)?)\s*["″]\s*)?([NSEW])/gi;
  const parts = [...s.matchAll(re)];
  if (parts.length === 2) {
    const conv = (p) => {
      const v = Number(p[1]) + (Number(p[2] || 0)) / 60 + (Number(p[3] || 0)) / 3600;
      return /[SW]/i.test(p[4]) ? -v : v;
    };
    const a = parts[0], b = parts[1];
    const lat = /[NS]/i.test(a[4]) ? conv(a) : conv(b);
    const lon = /[EW]/i.test(a[4]) ? conv(a) : conv(b);
    if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180) return { lat, lon };
  }
  return null;
}

export function toDms(dec, isLat) {
  const hemi = isLat ? (dec >= 0 ? 'N' : 'S') : (dec >= 0 ? 'E' : 'W');
  const a = Math.abs(dec);
  const d = Math.floor(a), mFull = (a - d) * 60, m = Math.floor(mFull), sec = (mFull - m) * 60;
  return `${d}°${String(m).padStart(2, '0')}'${sec.toFixed(1).padStart(4, '0')}"${hemi}`;
}

export function haversine(lat1, lon1, lat2, lon2) {
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1), dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function utm(lat, lon) {
  const a = 6378137, f = 1 / 298.257223563, k0 = 0.9996;
  const e2 = f * (2 - f), ep2 = e2 / (1 - e2);
  const zone = Math.floor((lon + 180) / 6) + 1;
  const lon0 = ((zone - 1) * 6 - 180 + 3) * Math.PI / 180;
  const phi = lat * Math.PI / 180, lam = lon * Math.PI / 180;
  const N = a / Math.sqrt(1 - e2 * Math.sin(phi) ** 2);
  const T = Math.tan(phi) ** 2, C = ep2 * Math.cos(phi) ** 2, A = Math.cos(phi) * (lam - lon0);
  const M = a * ((1 - e2 / 4 - 3 * e2 ** 2 / 64 - 5 * e2 ** 3 / 256) * phi - (3 * e2 / 8 + 3 * e2 ** 2 / 32 + 45 * e2 ** 3 / 1024) * Math.sin(2 * phi) + (15 * e2 ** 2 / 256 + 45 * e2 ** 3 / 1024) * Math.sin(4 * phi) - (35 * e2 ** 3 / 3072) * Math.sin(6 * phi));
  let x = k0 * N * (A + (1 - T + C) * A ** 3 / 6 + (5 - 18 * T + T ** 2 + 72 * C - 58 * ep2) * A ** 5 / 120) + 500000;
  let y = k0 * (M + N * Math.tan(phi) * (A ** 2 / 2 + (5 - T + 9 * C + 4 * C ** 2) * A ** 4 / 24 + (61 - 58 * T + T ** 2 + 600 * C - 330 * ep2) * A ** 6 / 720));
  if (lat < 0) y += 10000000;
  const bands = 'CDEFGHJKLMNPQRSTUVWX';
  const band = lat >= -80 && lat < 84 ? bands[Math.floor((lat + 80) / 8)] : '?';
  return { zone, hemisphere: lat >= 0 ? 'N' : 'S', band, easting: Math.round(x), northing: Math.round(y), text: `${zone}${band} ${Math.round(x)} ${Math.round(y)}` };
}

/* ----------------------------- solar ephemeris ----------------------------- */

const rad = (d) => (d * Math.PI) / 180;
const deg = (r) => (r * 180) / Math.PI;

export function solarPosition(date, lat, lon) {
  const d = date instanceof Date ? date : new Date(date);
  const jd = d.getTime() / 86400000 + 2440587.5;
  const n = jd - 2451545.0;
  const T = n / 36525;
  const L0 = ((280.46646 + T * (36000.76983 + 0.0003032 * T)) % 360 + 360) % 360;
  const M = 357.52911 + T * (35999.05029 - 0.0001537 * T);
  const e = 0.016708634 - T * (0.000042037 + 0.0000001267 * T);
  const Cc = Math.sin(rad(M)) * (1.914602 - T * (0.004817 + 0.000014 * T)) + Math.sin(rad(2 * M)) * (0.019993 - 0.000101 * T) + Math.sin(rad(3 * M)) * 0.000289;
  const trueLong = L0 + Cc;
  const omega = 125.04 - 1934.136 * T;
  const lambda = trueLong - 0.00569 - 0.00478 * Math.sin(rad(omega));
  const eps0 = 23 + (26 + (21.448 - T * (46.815 + T * (0.00059 - T * 0.001813))) / 60) / 60;
  const eps = eps0 + 0.00256 * Math.cos(rad(omega));
  const decl = Math.asin(Math.sin(rad(eps)) * Math.sin(rad(lambda)));
  const y = Math.tan(rad(eps / 2)) ** 2;
  const eqTime = 4 * deg(y * Math.sin(2 * rad(L0)) - 2 * e * Math.sin(rad(M)) + 4 * e * y * Math.sin(rad(M)) * Math.cos(2 * rad(L0)) - 0.5 * y * y * Math.sin(4 * rad(L0)) - 1.25 * e * e * Math.sin(2 * rad(M)));
  const utcMin = d.getUTCHours() * 60 + d.getUTCMinutes() + d.getUTCSeconds() / 60 + d.getUTCMilliseconds() / 60000;
  let tst = (utcMin + eqTime + 4 * lon) % 1440; if (tst < 0) tst += 1440;
  const ha = tst / 4 - 180;
  const latR = rad(lat), haR = rad(ha);
  const east = -Math.cos(decl) * Math.sin(haR);
  const north = Math.sin(decl) * Math.cos(latR) - Math.cos(decl) * Math.cos(haR) * Math.sin(latR);
  const up = Math.sin(decl) * Math.sin(latR) + Math.cos(decl) * Math.cos(haR) * Math.cos(latR);
  const elevation = deg(Math.asin(Math.max(-1, Math.min(1, up))));
  let azimuth = deg(Math.atan2(east, north)); if (azimuth < 0) azimuth += 360;
  // sunrise / sunset (standard refraction -0.833°)
  const cosH = (Math.sin(rad(-0.833)) - Math.sin(latR) * Math.sin(decl)) / (Math.cos(latR) * Math.cos(decl));
  let sunrise = null, sunset = null, solarNoon = null, dayLengthMin = null, polar = null;
  const noonMin = 720 - 4 * lon - eqTime;
  solarNoon = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) + noonMin * 60000);
  if (cosH > 1) { polar = 'polar-night'; dayLengthMin = 0; }
  else if (cosH < -1) { polar = 'polar-day'; dayLengthMin = 1440; }
  else {
    const H = deg(Math.acos(cosH));
    const riseMin = noonMin - 4 * H, setMin = noonMin + 4 * H;
    sunrise = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) + riseMin * 60000);
    sunset = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) + setMin * 60000);
    dayLengthMin = 8 * H;
  }
  return {
    date: d.toISOString(), lat, lon, elevation: Number(elevation.toFixed(2)), azimuth: Number(azimuth.toFixed(1)),
    declination: Number(deg(decl).toFixed(2)), eqTimeMinutes: Number(eqTime.toFixed(2)), hourAngle: Number(ha.toFixed(2)),
    sunrise: sunrise ? sunrise.toISOString() : null, sunset: sunset ? sunset.toISOString() : null,
    solarNoon: solarNoon.toISOString(), dayLengthMinutes: dayLengthMin != null ? Math.round(dayLengthMin) : null, polar,
  };
}

export function shadowInfo(lat, lon, date, objectHeight = 1.75) {
  const sp = solarPosition(date, lat, lon);
  const h = Math.max(0, Number(objectHeight) || 0);
  if (sp.elevation <= 0) return { ...sp, shadowLength: null, shadowDirection: null, note: 'The sun is below the horizon at this time — no shadow.' };
  const length = h / Math.tan(rad(Math.max(0.5, sp.elevation)));
  // shadow points opposite the sun azimuth
  const dir = (sp.azimuth + 180) % 360;
  const compass = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'][Math.round(dir / 22.5) % 16];
  return {
    ...sp, shadowLength: Number(length.toFixed(2)), shadowLengthPerMeter: Number((1 / Math.tan(rad(Math.max(0.5, sp.elevation)))).toFixed(2)),
    shadowDirection: Number(dir.toFixed(1)), shadowCompass: compass,
    note: `Sun at azimuth ${sp.azimuth.toFixed(1)}° (${['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'][Math.round(sp.azimuth / 22.5) % 16]}), elevation ${sp.elevation.toFixed(1)}° → a ${h} m object casts a ${length.toFixed(2)} m shadow toward ${dir.toFixed(1)}° (${compass}).`,
  };
}

/* ----------------------------- OSM services ----------------------------- */

export async function reverseGeocode(lat, lon) {
  const url = `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lon)}&zoom=18&addressdetails=1&extratags=1`;
  let r = await httpGet(url, { headers: { 'user-agent': `panoptes-osint/1.0 (OSINT research tool)` }, accept: 'application/json', timeout: 15000, retries: 1, cacheTtl: 24 * 3600 * 1000 });
  if (r.ok) {
    try {
      const j = JSON.parse(r.body);
      if (j && !j.error) {
        return { ok: true, source: 'nominatim', displayName: j.display_name, name: j.name || null, category: j.category, type: j.type, address: j.address || {}, lat: Number(j.lat), lon: Number(j.lon), bounds: j.boundingbox, raw: j };
      }
    } catch { /* fall through */ }
  }
  // fallback: BigDataCloud free reverse geocoder (no key)
  const fb = await httpGet(`https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=${encodeURIComponent(lat)}&longitude=${encodeURIComponent(lon)}&localityLanguage=en`, { accept: 'application/json', timeout: 12000, retries: 0, cacheTtl: 24 * 3600 * 1000 });
  if (fb.ok) {
    try {
      const j = JSON.parse(fb.body);
      return { ok: true, source: 'bigdatacloud', displayName: [j.locality, j.city, j.principalSubdivision, j.countryName].filter(Boolean).join(', '), city: j.city, locality: j.locality, region: j.principalSubdivision, country: j.countryName, countryCode: j.countryCode, postcode: j.postcode, raw: j };
    } catch { /* ignore */ }
  }
  return { ok: false, error: r.error || `HTTP ${r.status}` };
}

export async function forwardGeocode(query) {
  const url = `https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=${encodeURIComponent(query)}`;
  const r = await httpGet(url, { headers: { 'user-agent': 'panoptes-osint/1.0 (OSINT research tool)' }, accept: 'application/json', timeout: 15000, retries: 1, cacheTtl: 24 * 3600 * 1000 });
  if (!r.ok) return { ok: false, error: r.error || `HTTP ${r.status}` };
  try {
    const j = JSON.parse(r.body);
    if (!Array.isArray(j) || !j.length) return { ok: false, error: 'place not found' };
    return { ok: true, lat: Number(j[0].lat), lon: Number(j[0].lon), displayName: j[0].display_name, type: j[0].type };
  } catch { return { ok: false, error: 'bad response' }; }
}

const POI_CATS = [
  ['amenity', 'amenity'], ['tourism', 'tourism'], ['historic', 'historic'], ['leisure', 'leisure'],
  ['shop', 'shop'], ['office', 'office'], ['man_made', 'man_made'], ['natural', 'natural'], ['railway', 'railway'],
  ['aeroway', 'aeroway'], ['highway', 'highway'],
];

export async function nearbyPois(lat, lon, { radius = 150, limit = 60, categories = null } = {}) {
  const r = Math.max(10, Math.min(2000, Number(radius) || 150));
  const cats = (categories && categories.length ? categories : POI_CATS).filter(([k]) => POI_CATS.some((p) => p[0] === k));
  const parts = cats.map(([k]) => `nwr(around:${r},${lat},${lon})["${k}"];`).join('');
  const q = `[out:json][timeout:25];(${parts});out center tags ${limit};`;
  const endpoints = ['https://overpass-api.de/api/interpreter', 'https://overpass.kumi.systems/api/interpreter'];
  let lastErr = '';
  for (const ep of endpoints) {
    const res = await httpGet(`${ep}?data=${encodeURIComponent(q)}`, { headers: { 'user-agent': 'panoptes-osint/1.0 (OSINT research tool)' }, accept: 'application/json', timeout: 30000, retries: 0, cacheTtl: 3600 * 1000 });
    if (!res.ok) { lastErr = res.error || `HTTP ${res.status}`; continue; }
    try {
      const j = JSON.parse(res.body);
      const els = j.elements || [];
      const pois = els.map((e) => {
        const plat = e.lat ?? e.center?.lat, plon = e.lon ?? e.center?.lon;
        const t = e.tags || {};
        let category = 'other', kind = '';
        for (const [k] of POI_CATS) if (t[k]) { category = k; kind = t[k]; break; }
        return {
          id: `${e.type}/${e.id}`, name: t.name || t['name:en'] || null, category, kind,
          lat: plat, lon: plon, distance: plat != null ? Math.round(haversine(lat, lon, plat, plon)) : null,
          tags: Object.fromEntries(Object.entries(t).slice(0, 12)),
          osmUrl: `https://www.openstreetmap.org/${e.type}/${e.id}`,
        };
      }).filter((p) => p.lat != null).sort((a, b) => (a.distance ?? 1e9) - (b.distance ?? 1e9));
      return { ok: true, source: ep, radius: r, count: pois.length, pois };
    } catch { lastErr = 'bad Overpass JSON'; }
  }
  return { ok: false, error: lastErr || 'Overpass unavailable', radius: r, count: 0, pois: [] };
}
