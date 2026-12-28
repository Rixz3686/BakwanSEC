import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import countriesTopo from "world-atlas/countries-110m.json";

export const MAP_W = 800;
export const MAP_H = 420;

export function projectEquirect(lat: number, lon: number): [number, number] {
  const x = ((lon + 180) / 360) * MAP_W;
  const y = ((90 - lat) / 180) * MAP_H;
  return [x, y];
}

function ringToPath(ring: number[][]): string {
  if (ring.length === 0) return "";
  let d = "";
  let prevLon = ring[0][0];
  for (let i = 0; i < ring.length; i++) {
    const [lon, lat] = ring[i];
    const [x, y] = projectEquirect(lat, lon);
    // Start a new subpath when a polygon crosses the antimeridian to avoid horizontal streaks.
    const cmd = i === 0 || Math.abs(lon - prevLon) > 180 ? "M" : "L";
    d += `${cmd}${x.toFixed(1)},${y.toFixed(1)}`;
    prevLon = lon;
  }
  return `${d}Z`;
}

let cachedPaths: string[] | null = null;

export function getWorldCountryPaths(): string[] {
  if (cachedPaths) return cachedPaths;

  const topo = countriesTopo as unknown as Topology<{
    countries: GeometryCollection;
  }>;
  const geo = feature(topo, topo.objects.countries);
  const paths: string[] = [];

  for (const feat of geo.features) {
    const geom = feat.geometry;
    if (!geom) continue;
    if (geom.type === "Polygon") {
      const d = geom.coordinates.map(ringToPath).join("");
      if (d) paths.push(d);
    } else if (geom.type === "MultiPolygon") {
      for (const poly of geom.coordinates) {
        const d = poly.map(ringToPath).join("");
        if (d) paths.push(d);
      }
    }
  }

  cachedPaths = paths;
  return paths;
}
