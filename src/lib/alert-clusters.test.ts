import { describe, expect, it } from "vitest";
import L from "leaflet";
import { createAlertClusters, type AlertClusterClick } from "./alert-clusters";

describe("alert clusters", () => {
  it.each([45, 50])("clusters circle markers and delivers clicks at radius %i", (radius) => {
    const el = document.createElement("div");
    document.body.appendChild(el);
    const map = L.map(el, { center: [0, 0], zoom: 3, maxZoom: 18 });
    try {
      const group = createAlertClusters(radius);
      map.addLayer(group);
      const points = [L.circleMarker([0, 0]), L.circleMarker([0, 0])];
      let clicked: L.CircleMarker[] = [];
      group.on("clusterclick", (event: AlertClusterClick) => {
        clicked = event.layer?.getAllChildMarkers() ?? [];
      });
      group.addLayers(points);
      const icon = el.querySelector(".siem-cluster-small");
      expect(icon?.textContent).toBe("2");
      icon?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      expect(clicked).toHaveLength(2);
      for (const point of points) expect(clicked).toContain(point);
      group.clearLayers();
      expect(el.querySelector(".siem-cluster-small")).toBeNull();
    } finally {
      map.remove();
      el.remove();
    }
  });
});
