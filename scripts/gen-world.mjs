// Usage: npm i world-atlas@2 topojson-client@3 d3-geo@3 i18n-iso-countries@7 (in DIR), then
//   node scripts/gen-world.mjs DIR > app/src/lib/world.ts
// Generates app/src/lib/world.ts: a dotted land grid and country centroids (Natural Earth, public domain).
import { createRequire } from 'module';
const require = createRequire(process.argv[2] + '/');
const topo = require('topojson-client');
const d3 = await import(require.resolve('d3-geo'));
const iso = require('i18n-iso-countries');
const land50 = require('world-atlas/land-50m.json');
const countries = require('world-atlas/countries-50m.json');

const land = topo.feature(land50, land50.objects.land);
const STEP = 2, LON0 = -180, LAT_TOP = 82, LAT_BOT = -56;
const cols = 360 / STEP, rows = (LAT_TOP - LAT_BOT) / STEP;
const bits = new Uint8Array(Math.ceil((cols * rows) / 8));
let n = 0;
for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
  const lon = LON0 + (c + 0.5) * STEP, lat = LAT_TOP - (r + 0.5) * STEP;
  if (d3.geoContains(land, [lon, lat])) { const i = r * cols + c; bits[i >> 3] |= 1 << (i & 7); n++; }
}
const fc = topo.feature(countries, countries.objects.countries);
const cent = {};
for (const f of fc.features) {
  const a2 = iso.numericToAlpha2(String(f.id).padStart(3, '0'));
  if (!a2) continue;
  // largest polygon only (France without overseas territories, US mainland, …)
  let g = f.geometry;
  if (g.type === 'MultiPolygon') {
    let best = null, area = -1;
    for (const p of g.coordinates) { const ar = d3.geoArea({ type: 'Polygon', coordinates: p }); if (ar > area) { area = ar; best = p; } }
    g = { type: 'Polygon', coordinates: best };
  }
  const [lon, lat] = d3.geoCentroid(g);
  cent[a2] = [Math.round(lon * 10) / 10, Math.round(lat * 10) / 10];
}
// small places missing at 1:50m and common hosting locations
Object.assign(cent, { SG: cent.SG ?? [103.8, 1.35], HK: cent.HK ?? [114.2, 22.3], MT: cent.MT ?? [14.4, 35.9], LU: cent.LU ?? [6.1, 49.8], MC: cent.MC ?? [7.4, 43.7], BH: cent.BH ?? [50.6, 26.0], GI: cent.GI ?? [-5.35, 36.14] });
const b64 = Buffer.from(bits).toString('base64');
const out = `// Generated from Natural Earth 1:50m (public domain) via world-atlas – do not edit by hand.
// Dotted land grid (${STEP}° cells, ${n} land dots) and country centroids [lon, lat] of the largest land mass.
export const GRID = { step: ${STEP}, lon0: ${LON0}, latTop: ${LAT_TOP}, cols: ${cols}, rows: ${rows}, mask: '${b64}' };
export const CENTROIDS: Record<string, [number, number]> = ${JSON.stringify(cent)};
`;
process.stdout.write(out);
console.error('dots', n, 'countries', Object.keys(cent).length, 'bytes', out.length);
