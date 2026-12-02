package translate

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/config"
	"github.com/scalytics/kafSIEM/internal/collector/fetch"
	"github.com/scalytics/kafSIEM/internal/collector/parse"
)

type translationTransport func(*http.Request) (*http.Response, error)

func (f translationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTranslationPreservesInputOnEmptyOrIncompleteResponses(t *testing.T) {
	for _, tc := range []struct {
		body, want string
		fail       bool
	}{
		{`[[["Threat ","x"],["advisory","y"],[],[42],"bad"]]`, "Threat advisory", false},
		{`[]`, "Угроза", false}, {`null`, "Угроза", false}, {`[null]`, "Угроза", false}, {`[[[]]]`, "Угроза", false}, {`{`, "", true},
	} {
		client := fetch.NewWithHTTPClient(config.Default(), &http.Client{Transport: translationTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("q") != "Угроза" {
				t.Error("HTML was not stripped from translation input")
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})})
		got, err := toEnglish(t.Context(), client, "<p>Угроза</p>")
		if tc.fail {
			if err == nil {
				t.Fatal("invalid translation JSON accepted")
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("response %s: got %q %v, want %q", tc.body, got, err, tc.want)
		}
	}
}

func TestTranslationBatchTranslatesOnlyNonLatinFields(t *testing.T) {
	calls := 0
	client := fetch.NewWithHTTPClient(config.Default(), &http.Client{Transport: translationTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`[[["Translated"]]]`))}, nil
	})})
	items := []parse.FeedItem{{Title: "Угроза", Summary: "中文", Link: "https://agency.test/1"}, {Title: "English", Summary: "Unchanged"}}
	got, err := Batch(t.Context(), client, items)
	if err != nil || calls != 2 || got[0].Title != "Translated" || got[0].Summary != "Translated" || got[1].Title != "English" || got[0].Link != items[0].Link {
		t.Fatalf("translation batch: %+v calls=%d err=%v", got, calls, err)
	}
	if items[0].Title != "Угроза" {
		t.Fatal("translation mutated input")
	}
}
