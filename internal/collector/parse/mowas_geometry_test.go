package parse

import (
	"encoding/json"
	"math"
	"testing"
)

func TestWarningGeometryCentroidsAndMalformedShapes(t *testing.T) {
	for _, tc := range []struct {
		kind, coords string
		lat, lng     float64
		ok, fail     bool
	}{
		{"Point", `[12,48]`, 48, 12, true, false}, {"Point", `[12]`, 0, 0, false, false},
		{"MultiPoint", `[[10,40],[12,42]]`, 41, 11, true, false},
		{"Polygon", `[[[0,0],[4,0],[4,4],[0,4],[0,0]]]`, 2, 2, true, false},
		{"MultiPolygon", `[[[[0,0],[2,0],[2,2],[0,2],[0,0]]],[[[2,0],[4,0],[4,2],[2,2],[2,0]]]]`, 1, 2, true, false},
		{"MultiPolygon", `[]`, 0, 0, false, false}, {"LineString", `[]`, 0, 0, false, false},
		{"Point", `{}`, 0, 0, false, true}, {"MultiPoint", `{}`, 0, 0, false, true}, {"Polygon", `{}`, 0, 0, false, true}, {"MultiPolygon", `{}`, 0, 0, false, true},
	} {
		lat, lng, _, ok, err := geometryCentroid(mowasGeometry{Type: tc.kind, Coordinates: json.RawMessage(tc.coords)})
		if tc.fail {
			if err == nil {
				t.Fatalf("%s accepted malformed coordinates", tc.kind)
			}
			continue
		}
		if err != nil || ok != tc.ok || math.Abs(lat-tc.lat) > 0.001 || math.Abs(lng-tc.lng) > 0.001 {
			t.Fatalf("%s %s: %f %f %v %v", tc.kind, tc.coords, lat, lng, ok, err)
		}
	}
}
