package fetch

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/config"
)

func TestOpenStreamDecodesCompressionAndHonorsRedirectPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/data", 302)
		case "/data":
			if r.Header.Get("Accept") != "application/x-ndjson" || r.Header.Get("Accept-Language") == "" {
				t.Error("missing feed headers")
			}
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, "{\"id\":1}\n")
			z.Close()
		case "/broken":
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, "not gzip")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := New(config.Default())
	stream, err := client.OpenStream(t.Context(), server.URL+"/redirect", true, "application/x-ndjson")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || string(body) != "{\"id\":1}\n" {
		t.Fatalf("decoded stream: %q %v", body, err)
	}
	for _, tc := range []struct {
		path     string
		redirect bool
	}{{"/redirect", false}, {"/missing", true}, {"/broken", true}} {
		if stream, err := client.OpenStream(t.Context(), server.URL+tc.path, tc.redirect, "application/x-ndjson"); err == nil {
			stream.Close()
			t.Fatalf("%s should fail", tc.path)
		}
	}
	if _, err := client.OpenStream(t.Context(), "://bad", true, ""); err == nil {
		t.Fatal("invalid URL accepted")
	}
	if _, err := client.OpenStream(t.Context(), "http://127.0.0.1:0", true, ""); err == nil || !strings.Contains(err.Error(), "fetch") {
		t.Fatalf("connection failure lost: %v", err)
	}
}
