/*
 * kafSIEM
 * Portions derived from novatechflow/osint-siem and cyberdude88/osint-siem.
 * See NOTICE for provenance and LICENSE for repository-local terms.
 */

import L from "leaflet";
import { setWorkerUrl } from "maplibre-gl";
import maplibreWorkerUrl from "maplibre-gl/dist/maplibre-gl-worker.mjs?worker&url";
import { maplibreGL } from "@maplibre/maplibre-gl-leaflet";
import "maplibre-gl/dist/maplibre-gl.css";

export const OPENFREEMAP_TILE_ORIGIN = "https://tiles.openfreemap.org";
export const OPENFREEMAP_DARK_STYLE = `${OPENFREEMAP_TILE_ORIGIN}/styles/dark`;
export const OPENFREEMAP_ATTRIBUTION =
  '<a href="https://openfreemap.org">OpenFreeMap</a> <a href="https://www.openmaptiles.org/">&copy; OpenMapTiles</a> Data from <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>';
export const MAP_MAX_ZOOM = 18;

export function addDarkBasemap(map: L.Map): L.Layer {
  // Vite must bundle the v6 worker explicitly; runtime-relative lookup targets
  // a missing asset after the main MapLibre module is bundled into a chunk.
  setWorkerUrl(maplibreWorkerUrl);
  if (!Number.isFinite(map.getMaxZoom())) {
    map.setMaxZoom(MAP_MAX_ZOOM);
  }
  return maplibreGL({
    style: OPENFREEMAP_DARK_STYLE,
    attributionControl: false,
    interactive: false,
    renderWorldCopies: false,
  }).addTo(map);
}
