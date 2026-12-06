package enrichment

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/git-pkgs/registries"
	registryclient "github.com/git-pkgs/registries/client"
)

func TestRegistriesClientBlocksLoopbackRepositoryURL(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewRegistriesClient()
	purl := "pkg:npm/lodash?repository_url=" + url.QueryEscape(srv.URL)

	_, err := c.GetVersions(context.Background(), purl)
	if err == nil {
		t.Fatalf("expected safehttp to refuse loopback %s, got nil error", srv.URL)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("loopback server received %d requests; safehttp gate did not block dial", n)
	}
}

func TestNewRegistriesClientWithInjectedClient(t *testing.T) {
	var hits atomic.Int32
	var gotUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotUA.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
  "_id": "example",
  "versions": {"1.0.0": {}},
  "time": {"1.0.0": "2026-01-01T00:00:00Z"}
}`))
	}))
	defer srv.Close()

	injected := registries.NewClient(registryclient.WithHTTPClient(srv.Client()))
	injected.UserAgent = "proxy-test"
	c := NewRegistriesClient(WithRegistriesClient(injected), WithRegistriesUserAgent("ignored"))
	if c.client != injected {
		t.Fatal("NewRegistriesClient did not use the injected client")
	}

	purl := "pkg:npm/example?repository_url=" + url.QueryEscape(srv.URL)
	versions, err := c.GetVersions(context.Background(), purl)
	if err != nil {
		t.Fatalf("GetVersions: %v", err)
	}
	if len(versions) != 1 || versions[0].Number != "1.0.0" {
		t.Fatalf("GetVersions() = %+v, want [1.0.0]", versions)
	}
	if hits.Load() == 0 {
		t.Fatal("injected client did not reach the loopback server")
	}
	if ua, _ := gotUA.Load().(string); ua != "proxy-test" {
		t.Fatalf("User-Agent = %q, want the injected client's %q", ua, "proxy-test")
	}
}

func TestNewRegistriesClientOptions(t *testing.T) {
	tests := []struct {
		name   string
		opts   []RegistriesOption
		wantUA string
	}{
		{name: "defaults", wantUA: defaultUserAgent},
		{name: "user agent", opts: []RegistriesOption{WithRegistriesUserAgent("custom/1.0")}, wantUA: "custom/1.0"},
		{name: "nil client falls back to default", opts: []RegistriesOption{WithRegistriesClient(nil)}, wantUA: defaultUserAgent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewRegistriesClient(tt.opts...)
			if c == nil || c.client == nil {
				t.Fatal("NewRegistriesClient returned a nil client")
			}
			if c.client.UserAgent != tt.wantUA {
				t.Fatalf("UserAgent = %q, want %q", c.client.UserAgent, tt.wantUA)
			}
		})
	}
}

func TestNewRegistriesClientNilClientKeepsSafeHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewRegistriesClient(WithRegistriesClient(nil))
	purl := "pkg:npm/lodash?repository_url=" + url.QueryEscape(srv.URL)
	if _, err := c.GetVersions(context.Background(), purl); err == nil {
		t.Fatal("expected safehttp to refuse loopback, got nil error")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback server received %d requests; safehttp gate did not block dial", n)
	}
}

func TestRegistriesClientBulkLookupUsesSharedLatestPolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
  "_id": "example",
  "versions": {
    "2.0.0": {"deprecated": "use the stable line"},
    "1.5.0": {},
    "1.0.0": {}
  },
  "time": {
    "1.5.0": "2025-01-01T00:00:00Z",
    "1.0.0": "2026-01-01T00:00:00Z"
  }
}`))
	}))
	defer srv.Close()

	httpClient := registries.NewClient(registryclient.WithHTTPClient(srv.Client()))
	c := &RegistriesClient{client: httpClient}
	purl := "pkg:npm/example?repository_url=" + url.QueryEscape(srv.URL)

	result, err := c.BulkLookup(context.Background(), []string{purl})
	if err != nil {
		t.Fatalf("BulkLookup: %v", err)
	}
	if result[purl] == nil || result[purl].LatestVersion != "1.0.0" {
		t.Fatalf("BulkLookup() = %+v, want latest version 1.0.0", result[purl])
	}
}

func TestRegistriesClientGetPackage(t *testing.T) {
	var requests atomic.Int32
	var countExample atomic.Bool
	countExample.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example":
			if countExample.Load() {
				requests.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
  "_id": "example",
  "versions": {"1.5.0": {}, "1.0.0": {}},
  "time": {"1.5.0": "2025-01-01T00:00:00Z", "1.0.0": "2026-01-01T00:00:00Z"}
}`))
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	httpClient := registries.NewClient(registryclient.WithHTTPClient(srv.Client()), registryclient.WithMaxRetries(0))
	c := &RegistriesClient{client: httpClient}
	repo := "?repository_url=" + url.QueryEscape(srv.URL)

	example := "pkg:npm/example" + repo
	info, err := c.GetPackage(context.Background(), example)
	if err != nil {
		t.Fatalf("GetPackage: %v", err)
	}
	countExample.Store(false)
	bulk, err := c.BulkLookup(context.Background(), []string{example})
	if err != nil {
		t.Fatalf("BulkLookup: %v", err)
	}
	if info == nil || info.Name != "example" || info.LatestVersion != "1.0.0" || info.Source != "registries" {
		t.Fatalf("GetPackage() = %+v, want example at latest 1.0.0", info)
	}
	if !reflect.DeepEqual(info, bulk[example]) {
		t.Errorf("GetPackage() = %+v, BulkLookup() = %+v; want the same", info, bulk[example])
	}

	for name, wantNotFound := range map[string]bool{"missing": true, "broken": false} {
		info, err := c.GetPackage(context.Background(), "pkg:npm/"+name+repo)
		if err == nil {
			t.Errorf("GetPackage(%s) = %+v, nil; want an error", name, info)
			continue
		}
		if got := errors.Is(err, registries.ErrNotFound); got != wantNotFound {
			t.Errorf("GetPackage(%s) error %v: errors.Is(ErrNotFound) = %v, want %v", name, err, got, wantNotFound)
		}
	}

	if got := requests.Load(); got != 2 {
		t.Errorf("registry requests for example = %d, want 2 (package and versions)", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if info, err := c.GetPackage(ctx, example); !errors.Is(err, context.Canceled) {
		t.Errorf("GetPackage(canceled) = %+v, %v; want context.Canceled", info, err)
	}
}

func TestVersionInfoFromRegistryIncludesStatusAndMetadata(t *testing.T) {
	publishedAt := time.Date(2024, time.January, 2, 3, 4, 5, 0, time.UTC)
	got := versionInfoFromRegistry(registries.Version{
		Number:      "1.2.3",
		PublishedAt: publishedAt,
		Integrity:   "sha256-example",
		Licenses:    "MIT",
		Status:      registries.StatusRetracted,
		Metadata:    map[string]any{"reason": "security issue"},
	})

	if got.Number != "1.2.3" || got.PublishedAt != publishedAt || got.Integrity != "sha256-example" || got.License != "MIT" {
		t.Fatalf("version metadata = %+v", got)
	}
	if got.Status != string(registries.StatusRetracted) || got.Yanked {
		t.Fatalf("status metadata = %+v, want retracted", got)
	}
	if got.Metadata["reason"] != "security issue" {
		t.Fatalf("Metadata = %#v, want reason", got.Metadata)
	}

	yanked := versionInfoFromRegistry(registries.Version{Status: registries.StatusYanked})
	if yanked.Status != string(registries.StatusYanked) || !yanked.Yanked {
		t.Fatalf("yanked status metadata = %+v", yanked)
	}
}

func TestRegistriesClientBulkLookupCopiesFundingAndMaintainers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/funded":
			_, _ = w.Write([]byte(`{
  "_id": "funded",
  "dist-tags": {"latest": "1.0.0"},
  "versions": {
    "1.0.0": {
      "funding": [
        "https://github.com/sponsors/funded",
        {"type": "opencollective", "url": "https://opencollective.com/funded"}
      ]
    }
  },
  "maintainers": [{"name": "alice", "email": "alice@example.com"}]
}`))
		case "/unfunded":
			_, _ = w.Write([]byte(`{
  "_id": "unfunded",
  "dist-tags": {"latest": "2.0.0"},
  "versions": {"2.0.0": {}}
}`))
		case "/api/v1/gems/rails.json":
			_, _ = w.Write([]byte(`{
  "name": "rails",
  "version": "7.1.0",
  "funding_uri": "https://github.com/sponsors/rails"
}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	httpClient := registries.NewClient(registryclient.WithHTTPClient(srv.Client()))
	c := &RegistriesClient{client: httpClient}
	repo := "?repository_url=" + url.QueryEscape(srv.URL)
	funded := "pkg:npm/funded" + repo
	unfunded := "pkg:npm/unfunded" + repo
	gem := "pkg:gem/rails" + repo

	result, err := c.BulkLookup(context.Background(), []string{funded, unfunded, gem})
	if err != nil {
		t.Fatalf("BulkLookup: %v", err)
	}

	tests := []struct {
		purl            string
		wantFunding     []string
		wantMaintainers []Maintainer
	}{
		{
			purl:            funded,
			wantFunding:     []string{"https://github.com/sponsors/funded", "https://opencollective.com/funded"},
			wantMaintainers: []Maintainer{{Login: "alice", Email: "alice@example.com"}},
		},
		{purl: unfunded},
		{purl: gem, wantFunding: []string{"https://github.com/sponsors/rails"}},
	}
	for _, tt := range tests {
		info := result[tt.purl]
		if info == nil {
			t.Fatalf("BulkLookup() missing result for %s", tt.purl)
		}
		if !reflect.DeepEqual(info.FundingLinks, tt.wantFunding) {
			t.Errorf("%s FundingLinks = %#v, want %#v", tt.purl, info.FundingLinks, tt.wantFunding)
		}
		if !reflect.DeepEqual(info.Maintainers, tt.wantMaintainers) {
			t.Errorf("%s Maintainers = %#v, want %#v", tt.purl, info.Maintainers, tt.wantMaintainers)
		}
	}
}

func TestMaintainersFromRegistry(t *testing.T) {
	if got := maintainersFromRegistry(nil); got != nil {
		t.Errorf("maintainersFromRegistry(nil) = %#v, want nil", got)
	}
	if got := maintainersFromRegistry([]registries.Maintainer{}); got != nil {
		t.Errorf("maintainersFromRegistry(empty) = %#v, want nil", got)
	}

	got := maintainersFromRegistry([]registries.Maintainer{{
		UUID:  "123",
		Login: "alice",
		Name:  "Alice",
		Email: "alice@example.com",
		URL:   "https://example.com/alice",
		Role:  "owner",
	}})
	want := []Maintainer{{
		Login: "alice",
		Name:  "Alice",
		Email: "alice@example.com",
		URL:   "https://example.com/alice",
		Role:  "owner",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("maintainersFromRegistry() = %#v, want %#v", got, want)
	}
}
