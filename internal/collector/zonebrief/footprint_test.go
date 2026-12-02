package zonebrief

import (
	"math"
	"reflect"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/model"
)

func TestFootprintProducesClosedPolygonsForSparseAndDenseEvidence(t *testing.T) {
	for _, hotspots := range [][]model.ZoneBriefingHotspot{
		nil, {{}}, {{Lat: 1, Lng: 1, EventCount: 100}}, {{Lat: 2, Lng: 3}, {Lat: 1, Lng: 1}},
		{{Lat: 1, Lng: 1}, {Lat: 2, Lng: 2}, {Lat: 3, Lng: 3}},
		{{Lat: 1, Lng: 1}, {Lat: 3, Lng: 1}, {Lat: 3, Lng: 3}, {Lat: 1, Lng: 3}, {Lat: 2, Lng: 2}, {Lat: 1, Lng: 1}},
	} {
		geometry, ok := lensFootprintGeometry(hotspots)
		if len(hotspots) == 0 || (len(hotspots) == 1 && hotspots[0].Lat == 0) {
			if ok {
				t.Fatal("missing coordinates should not create footprint")
			}
			continue
		}
		if !ok || geometry["type"] != "Polygon" {
			t.Fatalf("invalid footprint: %v", geometry)
		}
		ring := geometry["coordinates"].([][][]float64)[0]
		if len(ring) < 4 || !reflect.DeepEqual(ring[0], ring[len(ring)-1]) {
			t.Fatalf("polygon is not closed: %v", ring)
		}
		for _, point := range ring {
			if math.IsNaN(point[0]) || math.IsNaN(point[1]) {
				t.Fatal("invalid polygon coordinates")
			}
		}
	}
}
