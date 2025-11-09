package oauth2

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// ClientConfig defines the OAuth2/OIDC client configuration that can be applied globally
// or on a per-endpoint basis.
type ClientConfig struct {
	Name                       string `json:"name,omitempty"`
	WellKnownUrl               string `json:"wellKnownUrl,omitempty"`
	ServerURL                  string `json:"serverUrl,omitempty"`
	TokenURL                   string `json:"tokenUrl,omitempty"`
	UserInfoURL                string `json:"userInfoUrl,omitempty"`
	Scopes                     string `json:"scopes,omitempty"`
	ClientID                   string `json:"clientId,omitempty"`
	ClientSecret               string `json:"clientSecret,omitempty"`
	CodeChallengeMethod        string `json:"codeChallengeMethod,omitempty"`
	ConfigurationCacheDuration string `json:"configurationCacheDuration,omitempty"`
}

// Clone returns a shallow copy of the client configuration.
func (c *ClientConfig) Clone() *ClientConfig {
	if c == nil {
		return &ClientConfig{}
	}
	clone := *c
	return &clone
}

// Merge returns a cloned configuration overridden by the provided configuration.
// Empty strings in the override configuration are ignored, so the base value is preserved.
func (c *ClientConfig) Merge(override *ClientConfig) *ClientConfig {
	base := c.Clone()
	if override == nil {
		return base
	}

	if override.Name != "" {
		base.Name = override.Name
	}
	if override.WellKnownUrl != "" {
		base.WellKnownUrl = override.WellKnownUrl
	}
	if override.ServerURL != "" {
		base.ServerURL = override.ServerURL
	}
	if override.TokenURL != "" {
		base.TokenURL = override.TokenURL
	}
	if override.UserInfoURL != "" {
		base.UserInfoURL = override.UserInfoURL
	}
	if override.Scopes != "" {
		base.Scopes = override.Scopes
	}
	if override.ClientID != "" {
		base.ClientID = override.ClientID
	}
	if override.ClientSecret != "" {
		base.ClientSecret = override.ClientSecret
	}
	if override.CodeChallengeMethod != "" {
		base.CodeChallengeMethod = override.CodeChallengeMethod
	}
	if override.ConfigurationCacheDuration != "" {
		base.ConfigurationCacheDuration = override.ConfigurationCacheDuration
	}

	return base
}

// ScopeList returns the configured scopes as a deduplicated slice.
func (c *ClientConfig) ScopeList() []string {
	if c == nil || c.Scopes == "" {
		return nil
	}

	seen := map[string]struct{}{}
	scopes := []string{}
	for _, scope := range strings.Split(c.Scopes, ",") {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if _, exists := seen[scope]; exists {
			continue
		}
		seen[scope] = struct{}{}
		scopes = append(scopes, scope)
	}

	sort.Strings(scopes)
	return scopes
}

// CacheDuration returns the parsed cache duration or the provided default value if parsing fails.
func (c *ClientConfig) CacheDuration(defaultValue time.Duration) time.Duration {
	if c == nil || strings.TrimSpace(c.ConfigurationCacheDuration) == "" {
		return defaultValue
	}

	duration, err := time.ParseDuration(strings.TrimSpace(c.ConfigurationCacheDuration))
	if err != nil || duration <= 0 {
		return defaultValue
	}
	return duration
}

// NormalizedCodeChallengeMethod returns a canonical uppercase representation of the configured method.
func (c *ClientConfig) NormalizedCodeChallengeMethod() string {
	if c == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(c.CodeChallengeMethod))
}

// Signature returns a deterministic hash of all relevant configuration fields. It is used for cache invalidation.
func (c *ClientConfig) Signature() string {
	if c == nil {
		return ""
	}

	builder := []string{
		strings.TrimSpace(c.Name),
		strings.TrimSpace(c.WellKnownUrl),
		strings.TrimSpace(c.ServerURL),
		strings.TrimSpace(c.TokenURL),
		strings.TrimSpace(c.UserInfoURL),
		strings.Join(c.ScopeList(), ","),
		strings.TrimSpace(c.ClientID),
		strings.TrimSpace(c.ClientSecret),
		strings.TrimSpace(c.NormalizedCodeChallengeMethod()),
		strings.TrimSpace(c.ConfigurationCacheDuration),
	}

	hash := sha256.Sum256([]byte(strings.Join(builder, "|")))
	return hex.EncodeToString(hash[:])
}

// IsUsable validates the minimum set of information required to initiate an OAuth2 flow.
func (c *ClientConfig) IsUsable() bool {
	if c == nil {
		return false
	}

	if strings.TrimSpace(c.ClientID) == "" {
		return false
	}

	if strings.TrimSpace(c.ClientSecret) == "" {
		return false
	}

	if strings.TrimSpace(c.WellKnownUrl) != "" {
		return true
	}

	return strings.TrimSpace(c.ServerURL) != "" &&
		strings.TrimSpace(c.TokenURL) != "" &&
		strings.TrimSpace(c.UserInfoURL) != ""
}


