package enrichment

import (
	"context"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/registries"
	_ "github.com/git-pkgs/registries/all"
	"github.com/git-pkgs/registries/client"
)

// RegistriesClient queries package registries directly.
type RegistriesClient struct {
	client *registries.Client
}

// RegistriesOption configures a RegistriesClient.
type RegistriesOption func(*registriesOptions)

type registriesOptions struct {
	client    *registries.Client
	userAgent string
}

// WithRegistriesClient makes the RegistriesClient send every request through
// c instead of building its own registries client. Use it to route lookups
// through a caching proxy, a private registry mirror or a custom transport.
// A nil c is ignored.
//
// WARNING: the default client refuses to dial loopback, RFC 1918 and
// link-local addresses, because a PURL's repository_url qualifier is
// attacker-controlled and would otherwise let a crafted PURL reach internal
// services (SSRF). An injected client gets none of that protection. If it
// may see untrusted PURLs, the caller must enforce an equivalent check
// itself, for example by building it with client.WithSafeHTTP().
//
// The injected client's UserAgent is used as is;
// WithRegistriesUserAgent does not change it.
func WithRegistriesClient(c *registries.Client) RegistriesOption {
	return func(o *registriesOptions) {
		o.client = c
	}
}

// WithRegistriesUserAgent sets the User-Agent for the default registries
// client. It has no effect when WithRegistriesClient supplies a client.
func WithRegistriesUserAgent(userAgent string) RegistriesOption {
	return func(o *registriesOptions) {
		o.userAgent = userAgent
	}
}

// NewRegistriesClient creates a client that queries registries directly.
// With no options it uses a registries client whose transport refuses
// loopback, RFC 1918 and link-local targets.
func NewRegistriesClient(opts ...RegistriesOption) *RegistriesClient {
	o := registriesOptions{userAgent: defaultUserAgent}
	for _, opt := range opts {
		opt(&o)
	}
	if o.client != nil {
		return &RegistriesClient{client: o.client}
	}
	// PURLs may carry an attacker-supplied repository_url qualifier that
	// NewFromPURL/BulkFetchPackages will fetch from; gate the client's
	// transport so loopback/RFC1918/link-local targets are refused.
	c := registries.NewClient(client.WithSafeHTTP())
	c.UserAgent = o.userAgent
	return &RegistriesClient{client: c}
}

func newRegistriesClient(userAgent string) *RegistriesClient {
	return NewRegistriesClient(WithRegistriesUserAgent(userAgent))
}

func (c *RegistriesClient) BulkLookup(ctx context.Context, purls []string) (map[string]*PackageInfo, error) {
	packages := registries.BulkFetchPackages(ctx, purls, c.client)

	// For packages without LatestVersion populated, use registries' shared
	// latest-release policy.
	var needLatest []string
	for purlStr, pkg := range packages {
		if pkg != nil && pkg.LatestVersion == "" {
			needLatest = append(needLatest, purlStr)
		}
	}

	latestVersions := registries.BulkFetchLatestVersions(ctx, needLatest, c.client)

	result := make(map[string]*PackageInfo, len(packages))
	for purlStr, pkg := range packages {
		if pkg == nil {
			continue
		}
		info := packageInfoFromRegistry(purlStr, pkg)
		if info.LatestVersion == "" {
			if latest := latestVersions[purlStr]; latest != nil {
				info.LatestVersion = latest.Number
			}
		}
		result[purlStr] = info
	}
	return result, nil
}

// GetPackage fetches metadata for one package. Unlike BulkLookup, it returns
// the registry's error: a missing package gives an error matching
// registries.ErrNotFound, and a registry that can't be queried gives a
// different one. It returns nil, nil when the registry reports no package
// without an error.
//
// LatestVersion follows the same policy as BulkLookup. If only the version
// lookup behind it fails, the package is returned without LatestVersion,
// unless ctx is done, in which case ctx's error is returned.
func (c *RegistriesClient) GetPackage(ctx context.Context, purlStr string) (*PackageInfo, error) {
	reg, name, _, err := registries.NewFromPURL(purlStr, c.client)
	if err != nil {
		return nil, err
	}
	pkg, err := reg.FetchPackage(ctx, name)
	if err != nil {
		return nil, err
	}
	if pkg == nil {
		return nil, nil
	}
	info := packageInfoFromRegistry(purlStr, pkg)
	if info.LatestVersion == "" {
		versions, err := reg.FetchVersions(ctx, name)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err == nil {
			if latest := registries.SelectLatestVersion(versions, reg.Ecosystem(), ""); latest != nil {
				info.LatestVersion = latest.Number
			}
		}
	}
	return info, nil
}

func packageInfoFromRegistry(purlStr string, pkg *registries.Package) *PackageInfo {
	ecosystem := purlType(purlStr)
	return &PackageInfo{
		Ecosystem:     ecosystem,
		Name:          pkg.Name,
		LatestVersion: pkg.LatestVersion,
		License:       pkg.Licenses,
		Description:   pkg.Description,
		Homepage:      pkg.Homepage,
		Repository:    pkg.Repository,
		RegistryURL:   extractRegistryURL(purlStr, ecosystem),
		FundingLinks:  pkg.FundingLinks,
		Maintainers:   maintainersFromRegistry(pkg.Maintainers),
		Source:        "registries",
	}
}

func purlType(purlStr string) string {
	p, err := purl.Parse(purlStr)
	if err != nil || p == nil {
		return ""
	}
	return p.Type
}

func (c *RegistriesClient) GetVersions(ctx context.Context, purlStr string) ([]VersionInfo, error) {
	reg, name, _, err := registries.NewFromPURL(purlStr, c.client)
	if err != nil {
		return nil, err
	}

	versions, err := reg.FetchVersions(ctx, name)
	if err != nil {
		return nil, err
	}

	result := make([]VersionInfo, 0, len(versions))
	for _, v := range versions {
		result = append(result, versionInfoFromRegistry(v))
	}
	return result, nil
}

func (c *RegistriesClient) GetVersion(ctx context.Context, purlStr string) (*VersionInfo, error) {
	v, err := registries.FetchVersionFromPURL(ctx, purlStr, c.client)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, nil
	}

	info := versionInfoFromRegistry(*v)
	return &info, nil
}

// maintainersFromRegistry converts maintainers returned by a registry's
// package endpoint. It returns nil when the registry supplied none.
func maintainersFromRegistry(maintainers []registries.Maintainer) []Maintainer {
	if len(maintainers) == 0 {
		return nil
	}
	result := make([]Maintainer, 0, len(maintainers))
	for _, m := range maintainers {
		result = append(result, Maintainer{
			Login: m.Login,
			Name:  m.Name,
			Email: m.Email,
			URL:   m.URL,
			Role:  m.Role,
		})
	}
	return result
}

func versionInfoFromRegistry(v registries.Version) VersionInfo {
	return VersionInfo{
		Number:      v.Number,
		PublishedAt: v.PublishedAt,
		Integrity:   v.Integrity,
		License:     v.Licenses,
		Status:      string(v.Status),
		Yanked:      v.Status == registries.StatusYanked,
		Metadata:    v.Metadata,
	}
}

// extractRegistryURL extracts the registry URL from a PURL qualifier or returns the default.
func extractRegistryURL(purlStr, ecosystem string) string {
	p, err := purl.Parse(purlStr)
	if err != nil {
		return registries.DefaultURL(ecosystem)
	}
	if url := p.Qualifier("repository_url"); url != "" {
		return url
	}
	return registries.DefaultURL(ecosystem)
}
