package dictionary

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scalytics/kafSIEM/internal/collector/model"
)

func TestDictionaryLanguageMatchingAndNegativePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dictionary.json")
	if err := os.WriteFile(path, []byte(`{"categories":{"cyber_advisory":{"default":{"strong":["  Vulnerability  ",""],"negative":["sport"],"url_hints":["/advisories/"]},"languages":{"es":{"strong":["vulnerabilidad"],"weak":["aviso"]},"ca":{"strong":["vulnerabilitat"]}}}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		country, feed, title, link string
		want                       bool
	}{
		{"US", "", "New vulnerability", "", true},
		{"ES", "", "aviso de seguridad", "", true},
		{"ES", "https://agency.test/?idiomaactual=ca", "vulnerabilitat", "", true},
		{"US", "", "Bulletin", "https://agency.test/advisories/1", true},
		{"US", "", "Sport vulnerability", "", false},
		{"US", "", "Weather", "", false},
	} {
		source := model.RegistrySource{FeedURL: tc.feed, Source: model.SourceMetadata{CountryCode: tc.country}}
		if got := s.Match(" CYBER_ADVISORY ", source, tc.title, tc.link); got != tc.want {
			t.Errorf("Match(%+v) = %v", tc, got)
		}
	}
	if !s.Match("unknown", model.RegistrySource{}, "anything", "") {
		t.Fatal("undefined categories should pass")
	}
	var empty *Store
	if !empty.Match("cyber_advisory", model.RegistrySource{}, "anything", "") {
		t.Fatal("nil dictionary should pass")
	}
	for _, content := range []string{"{", "{}"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path)
		if content == "{" && err == nil {
			t.Fatal("invalid JSON accepted")
		}
		if content == "{}" && (err != nil || !got.Match("unknown", model.RegistrySource{}, "", "")) {
			t.Fatal("empty dictionary should pass")
		}
	}
	if _, err := Load(path + "missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestLanguageCoverageForInternationalSources(t *testing.T) {
	for country, languages := range map[string][]string{
		"ES": {"es"}, "FR": {"fr"}, "DE": {"de"}, "IT": {"it"}, "PT": {"pt"}, "NL": {"nl"},
		"SE": {"sv"}, "NO": {"no"}, "DK": {"da"}, "FI": {"fi"}, "PL": {"pl"}, "CZ": {"cs"},
		"SK": {"sk"}, "SI": {"sl"}, "HR": {"hr", "sr"}, "RO": {"ro"}, "HU": {"hu"}, "LT": {"lt"},
		"LV": {"lv"}, "EE": {"et"}, "GR": {"el"}, "TR": {"tr"}, "UA": {"uk"}, "RU": {"ru"},
		"GE": {"ka"}, "AM": {"hy"}, "IL": {"he"}, "SA": {"ar"}, "IR": {"fa"}, "IN": {"hi", "en"},
		"PK": {"ur", "en"}, "BD": {"bn"}, "LK": {"si", "ta", "en"}, "NP": {"ne"}, "CN": {"zh"},
		"TW": {"zh-hant", "zh"}, "HK": {"zh-hant", "zh", "en"}, "JP": {"ja"}, "KR": {"ko"},
		"TH": {"th"}, "VN": {"vi"}, "ID": {"id"}, "MY": {"ms", "en"}, "PH": {"fil", "en"},
		"ZA": {"en", "af"}, "KE": {"sw", "en"}, "XX": nil,
	} {
		if got := languagesForCountry(country); !reflect.DeepEqual(got, languages) {
			t.Errorf("%s: %v, want %v", country, got, languages)
		}
	}
	for _, tc := range []struct{ url, language string }{{"https://agency.test/?idiomaactual=eu", "eu"}, {"https://agency.test/?idiomaactual=gl", "gl"}, {"https://agency.test/_ca/feed", "ca"}} {
		got := inferLanguages(model.RegistrySource{FeedURLs: []string{tc.url}})
		if len(got) != 2 || (got[0] != tc.language && got[1] != tc.language) {
			t.Errorf("missing language %s: %v", tc.language, got)
		}
	}
}
