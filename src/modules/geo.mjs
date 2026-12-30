import { parseCoords, toDms, utm, reverseGeocode, forwardGeocode, nearbyPois, shadowInfo, haversine } from '../core/geo.mjs';
import { analyzeFile } from '../core/exif.mjs';
import { unique } from '../core/util.mjs';

const SENSITIVE_POI = /embassy|consulate|military|barracks|police|prison|government|parliament|ministry|courthouse|airport|helipad|border|checkpoint|nuclear|power plant|substation|hospital|army|navy|air base|radar|missile|intelligence|security service/i;

/**
 * Geolocation module: coordinates (or place name, or EXIF GPS from a photo) →
 * reverse geocode, nearby OSM features, UTM/DMS, and solar-ephemeris / shadow
 * analysis for the photo timestamp.
 */
export async function runGeo(selector, opts = {}) {
  const started = Date.now();
  let lat, lon, place = null, exifFile = null, exifTime = null, source = 'coordinates';
  if (opts.exif) {
    const f = analyzeFile(opts.exif);
    if (!f.gps) throw new Error(`no GPS data found in ${f.name}`);
    lat = f.gps.lat; lon = f.gps.lon; exifFile = f; exifTime = f.gps.timestamp || (f.fields.dateTimeOriginal ? parseExifDate(f.fields.dateTimeOriginal) : null); source = 'EXIF GPS';
  } else if (opts.at) {
    const g = await forwardGeocode(opts.at);
    if (!g.ok) throw new Error(`place not found: ${opts.at}`);
    lat = g.lat; lon = g.lon; place = g.displayName; source = 'place search';
  } else {
    const c = parseCoords(selector);
    if (c) { lat = c.lat; lon = c.lon; }
    else {
      // Not coordinates: treat the selector as a place name and forward-geocode it.
      const text = String(selector || '').trim();
      if (!text || /[\d]/.test(text) && !/[a-zA-Z]/.test(text)) throw new Error('could not parse coordinates (use "48.8584,2.2945" or DMS, a place name, --at <place> or --exif <photo>)');
      const g = await forwardGeocode(text);
      if (!g.ok) throw new Error(`place not found: ${text}`);
      lat = g.lat; lon = g.lon; place = g.displayName; source = 'place search';
    }
  }
  const radius = Math.min(2000, Math.max(10, Number(opts.near) || 150));
  const when = opts.time ? new Date(opts.time) : (exifTime ? new Date(exifTime) : null);
  const dateValid = when && !Number.isNaN(when.getTime());
  const timeBasis = opts.time ? 'user-supplied time (UTC assumed)' : (exifFile ? 'EXIF timestamp (UTC assumed)' : '');
  const sun = dateValid ? { ...shadowInfo(lat, lon, when, Number(opts.height) || 1.75), timeBasis } : null;

  const [rev, pois] = await Promise.all([
    opts.reverse === false ? Promise.resolve({ ok: false }) : reverseGeocode(lat, lon),
    opts.pois === false ? Promise.resolve({ ok: false, pois: [], count: 0 }) : nearbyPois(lat, lon, { radius, limit: Math.min(80, Number(opts.limit) || 50) }),
  ]);

  const nodes = [], links = [], evidence = [], findings = [], pivots = [];
  const u = utm(lat, lon);
  const locVal = `${lat.toFixed(6)},${lon.toFixed(6)}`;
  const address = rev.ok ? (rev.address || {}) : {};
  const props = {
    lat, lon, dms: `${toDms(lat, true)} ${toDms(lon, false)}`, utm: u.text, utmZone: u.zone, utmBand: u.band,
    displayName: rev.ok ? rev.displayName : (place || null), address, category: rev.type || null,
    solar: sun ? { date: sun.date, elevation: sun.elevation, azimuth: sun.azimuth, sunrise: sun.sunrise, sunset: sun.sunset, dayLengthMinutes: sun.dayLengthMinutes, polar: sun.polar, shadowLength: sun.shadowLength, shadowDirection: sun.shadowDirection, shadowCompass: sun.shadowCompass, note: sun.note, timeBasis: opts.time ? 'user-supplied time (UTC assumed)' : (exifFile ? 'EXIF timestamp (UTC assumed)' : '') } : null,
    source,
  };
  nodes.push({ type: 'location', value: locVal, label: rev.ok && rev.name ? rev.name : (rev.ok ? (address.city || address.town || address.village || address.county || locVal) : locVal), props, confidence: exifFile ? 0.98 : 0.95 });

  evidence.push({ tool: 'geo', url: `nominatim:${lat},${lon}`, body: JSON.stringify({ displayName: rev.displayName || null, address, source: rev.source || null }), note: 'reverse geocode result' });
  if (rev.ok) {
    if (address.country) nodes.push({ type: 'note', value: `country:${address.country}`, label: address.country, props: { part: 'country' }, confidence: 0.9 });
    if (address.city || address.town || address.village) {
      const c = address.city || address.town || address.village;
      nodes.push({ type: 'note', value: `city:${c}`, label: c, props: { part: 'city', postcode: address.postcode, state: address.state || address.county }, confidence: 0.9 });
      links.push({ from: '@query', to: { type: 'note', value: `city:${c}` }, label: 'in city', confidence: 0.9 });
    }
    findings.push({ level: 'info', title: 'Reverse geocode', detail: `${rev.displayName} (${rev.source})` });
  }
  let nearSensitive = [];
  for (const p of (pois.pois || []).slice(0, 30)) {
    const val = p.name || `${p.category}:${p.kind}@${p.lat.toFixed(5)},${p.lon.toFixed(5)}`;
    const pv = `poi:${p.id}`;
    nodes.push({ type: 'poi', value: pv, label: p.name || `${p.kind || p.category} (${p.distance} m)`, props: { ...p, name: p.name }, confidence: 0.8 });
    links.push({ from: '@query', to: { type: 'poi', value: pv }, label: `${p.distance} m away`, confidence: 0.8 });
    if (SENSITIVE_POI.test(`${p.name || ''} ${p.kind || ''} ${JSON.stringify(p.tags || {})}`)) nearSensitive.push(p.name || p.kind);
  }
  if (pois.ok) {
    const highlights = [...pois.pois].sort((a, b) => (b.name ? 1 : 0) - (a.name ? 1 : 0) || a.distance - b.distance).slice(0, 10);
    findings.push({ level: 'info', title: `${pois.pois.length} OSM features within ${radius} m`, detail: highlights.map((p) => `${p.name || p.kind || p.category}${p.name && p.kind ? ' [' + p.kind + ']' : ''} (${p.distance} m)`).join(' · ') });
    if (nearSensitive.length) findings.push({ level: 'medium', title: 'Notable feature(s) nearby', detail: unique(nearSensitive).slice(0, 8).join(', ') + ' — landmarks, cameras and sensitive sites help confirm or refute the exact position.' });
    evidence.push({ tool: 'geo', url: `overpass:${lat},${lon}:${radius}`, body: JSON.stringify((pois.pois || []).map((p) => ({ id: p.id, name: p.name, category: p.category, kind: p.kind, lat: p.lat, lon: p.lon, distance: p.distance }))), note: `OpenStreetMap features within ${radius} m (Overpass)` });
    const nearest = pois.pois.slice(0, 3).filter((p) => p.name).map((p) => `${p.name} (${p.distance} m)`);
    if (nearest.length) findings.push({ level: 'info', title: 'Nearest named features', detail: nearest.join(' · ') });
  } else if (!opts.pois) findings.push({ level: 'low', title: 'Nearby POI lookup failed', detail: pois.error || 'Overpass API unavailable — coordinates and reverse geocoding are still valid.' });

  if (sun) {
    findings.push({ level: 'info', title: `Sun at ${sun.azimuth.toFixed(0)}° azimuth, ${sun.elevation.toFixed(1)}° elevation`, detail: sun.note + ` (${sun.timeBasis})` });
    if (sun.sunrise) findings.push({ level: 'info', title: `Sunrise ${sun.sunrise.slice(11, 16)} UTC · sunset ${sun.sunset.slice(11, 19)} UTC (approx., computed)`, detail: `Day length ${(sun.dayLengthMinutes / 60).toFixed(2)} h · solar noon ${sun.solarNoon.slice(11, 16)} UTC. Times assume the photo timestamp is UTC; shift by the local UTC offset if needed.` });
    else if (sun.polar) findings.push({ level: 'info', title: `Polar ${sun.polar === 'polar-day' ? 'day' : 'night'} at this date`, detail: 'The sun does not cross the horizon.' });
    if (sun.elevation <= 0) findings.push({ level: 'low', title: 'Sun below the horizon at the given time', detail: 'Outdoor photo with this timestamp is unlikely unless the time zone is off by several hours.' });
  }

  // EXIF source
  if (exifFile) {
    nodes.push({ type: 'image', value: exifFile.name, label: exifFile.name, props: { path: exifFile.path, sha256: exifFile.sha256, md5: exifFile.md5, bytes: exifFile.bytes, camera: [exifFile.fields.make, exifFile.fields.model].filter(Boolean).join(' ') || null, capturedAt: exifFile.fields.dateTimeOriginal || exifFile.gps.timestamp || null, artist: exifFile.fields.artist || null, software: exifFile.fields.software || null, gps: exifFile.gps }, confidence: 1 });
    links.push({ from: '@query', to: { type: 'image', value: exifFile.name }, label: 'GRS from EXIF GPS', confidence: 0.98 });
    evidence.push({ tool: 'geo', url: `file:${exifFile.name}`, body: exifFile.sha256, note: `SHA-256 of ${exifFile.name} (${exifFile.bytes} bytes) — hashed from the file bytes` });
    if (exifFile.gps.alt != null) findings.push({ level: 'info', title: `GPS altitude ${exifFile.gps.alt} m`, detail: `Map datum ${exifFile.gps.mapDatum || 'WGS-84 (assumed)'}${exifFile.gps.direction != null ? ' · camera heading ' + exifFile.gps.direction + '°' : ''}` });
  }

  // place search node naming
  if (place && rev.ok) findings.push({ level: 'info', title: 'Forward geocode match', detail: place });

  const summary = `${locVal} · ${rev.ok ? rev.displayName.split(',').slice(0, 3).join(', ') : 'no reverse geocode'} · ${pois.ok ? pois.pois.length + ' POIs in ' + radius + ' m' : 'POIs n/a'}${sun ? ` · sun ${sun.elevation.toFixed(0)}° / az ${sun.azimuth.toFixed(0)}°` : ''}`;
  return {
    module: 'geo', selector: locVal, queryType: 'location', title: `Geolocation · ${locVal}`, summary,
    nodes, links, evidence, findings, pivots,
    data: { lat, lon, source, radius, dms: props.dms, utm: u, reverse: rev.ok ? rev : null, pois: pois.ok ? { count: pois.count, source: pois.source, items: pois.pois } : { ok: false, error: pois.error }, solar: sun, exif: exifFile ? { name: exifFile.name, path: exifFile.path, sha256: exifFile.sha256 } : null },
    ms: Date.now() - started,
  };
}

function parseExifDate(s) {
  const m = /^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(String(s || ''));
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
}
