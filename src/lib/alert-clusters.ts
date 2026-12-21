/*
 * kafSIEM
 * Portions derived from novatechflow/osint-siem and cyberdude88/osint-siem.
 * See NOTICE for provenance and LICENSE for repository-local terms.
 */

import L from "leaflet";
import { MarkerClusterGroup, type MarkerCluster } from "leaflet.markercluster";

export type AlertClusterClick = Omit<L.LeafletEvent, "layer"> & { layer?: MarkerCluster<L.CircleMarker> };

export function createAlertClusters(maxClusterRadius: number) {
  const cluster = new MarkerClusterGroup<L.CircleMarker>({
    maxClusterRadius,
    spiderfyOnMaxZoom: false,
    zoomToBoundsOnClick: false,
    showCoverageOnHover: false,
    iconCreateFunction(c) {
      const count = c.getChildCount();
      let size: "small" | "medium" | "large" = "small";
      if (count >= 100) size = "large";
      else if (count >= 30) size = "medium";
      return L.divIcon({
        html: `<span>${count}</span>`,
        className: `siem-cluster siem-cluster-${size}`,
        iconSize: L.point(36, 36),
      });
    },
  });
  // The plugin declares its base class using Leaflet 2 generics. Narrow to the
  // Leaflet 1.9 runtime class so the map and event methods stay typed.
  if (!(cluster instanceof L.FeatureGroup)) throw new Error("Incompatible Leaflet instance");
  return cluster;
}
