package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"golang.org/x/oauth2"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	// DefaultOAuth2ConfigCacheTime defines the default cache duration for OAuth2 configuration
	DefaultOAuth2ConfigCacheTime = 60 * time.Second
)

type OAuth2RouterOptions struct {
	Logger               *logger.Logger
	Database             *database.Database
	DefaultClient        *ClientConfig
	ConfigCache          *ttlcache.Cache[string, *cachedOAuthConfig]
	DefaultCacheDuration time.Duration
}

type OIDCDiscoveryDocument struct {
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	ClaimsSupported                   []string `json:"claims_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	Issuer                            string   `json:"issuer"`
	JwksURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
}

type OAuth2Router struct {
	options              *OAuth2RouterOptions
	defaultCacheDuration time.Duration
}

type cachedOAuthConfig struct {
	Config              *oauth2.Config
	UserInfoURL         string
	CodeChallengeMethod string
	Signature           string
}

func loadDefaultClientConfig(db *database.Database) *ClientConfig {
	client := &ClientConfig{}
	if db == nil {
		return client
	}

	// Read persisted values if they exist. Ignore errors since keys may not exist yet.
	db.Read("oauth2", "oauth2WellKnownUrl", &client.WellKnownUrl)
	db.Read("oauth2", "oauth2ServerUrl", &client.ServerURL)
	db.Read("oauth2", "oauth2TokenUrl", &client.TokenURL)
	db.Read("oauth2", "oauth2UserInfoUrl", &client.UserInfoURL)
	db.Read("oauth2", "oauth2Scopes", &client.Scopes)
	db.Read("oauth2", "oauth2ClientId", &client.ClientID)
	db.Read("oauth2", "oauth2ClientSecret", &client.ClientSecret)
	db.Read("oauth2", "oauth2CodeChallengeMethod", &client.CodeChallengeMethod)

	var cacheDuration *time.Duration
	if err := db.Read("oauth2", "oauth2ConfigurationCacheTime", &cacheDuration); err == nil && cacheDuration != nil {
		client.ConfigurationCacheDuration = cacheDuration.String()
	}

	return client
}

func (ar *OAuth2Router) defaultClient() *ClientConfig {
	if ar == nil || ar.options == nil {
		return &ClientConfig{}
	}
	if ar.options.DefaultClient == nil {
		ar.options.DefaultClient = &ClientConfig{}
	}
	return ar.options.DefaultClient
}

func (ar *OAuth2Router) buildEffectiveClientConfig(endpointCfg *ClientConfig) *ClientConfig {
	base := ar.defaultClient()
	if endpointCfg == nil {
		return base.Clone()
	}
	return base.Merge(endpointCfg)
}

// NewOAuth2Router creates a new OAuth2Router object
func NewOAuth2Router(options *OAuth2RouterOptions) *OAuth2Router {
	if options == nil {
		return nil
	}

	if options.Database != nil {
		options.Database.NewTable("oauth2")
	}

	loadedDefault := loadDefaultClientConfig(options.Database)
	if options.DefaultClient == nil {
		options.DefaultClient = loadedDefault
	} else {
		options.DefaultClient = loadedDefault.Merge(options.DefaultClient)
	}

	if strings.TrimSpace(options.DefaultClient.ConfigurationCacheDuration) == "" {
		options.DefaultClient.ConfigurationCacheDuration = DefaultOAuth2ConfigCacheTime.String()
	}

	defaultTTL := options.DefaultClient.CacheDuration(DefaultOAuth2ConfigCacheTime)
	options.DefaultCacheDuration = defaultTTL

	options.ConfigCache = ttlcache.New[string, *cachedOAuthConfig](
		ttlcache.WithTTL[string, *cachedOAuthConfig](defaultTTL),
	)
	go options.ConfigCache.Start()

	ar := &OAuth2Router{
		options:              options,
		defaultCacheDuration: defaultTTL,
	}

	return ar
}

// HandleSetOAuth2Settings is the internal handler for setting the OAuth URL and HTTPS
func (ar *OAuth2Router) HandleSetOAuth2Settings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ar.handleSetOAuthSettingsGET(w, r)
	case http.MethodPost:
		ar.handleSetOAuthSettingsPOST(w, r)
	case http.MethodDelete:
		ar.handleSetOAuthSettingsDELETE(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (ar *OAuth2Router) handleSetOAuthSettingsGET(w http.ResponseWriter, r *http.Request) {
	//Return the current settings
	client := ar.defaultClient().Clone()
	cacheDuration := client.ConfigurationCacheDuration
	if strings.TrimSpace(cacheDuration) == "" {
		cacheDuration = DefaultOAuth2ConfigCacheTime.String()
	}

	js, _ := json.Marshal(map[string]interface{}{
		"oauth2WellKnownUrl":           client.WellKnownUrl,
		"oauth2ServerUrl":              client.ServerURL,
		"oauth2TokenUrl":               client.TokenURL,
		"oauth2UserInfoUrl":            client.UserInfoURL,
		"oauth2Scopes":                 client.Scopes,
		"oauth2ClientSecret":           client.ClientSecret,
		"oauth2ClientId":               client.ClientID,
		"oauth2CodeChallengeMethod":    client.CodeChallengeMethod,
		"oauth2ConfigurationCacheTime": cacheDuration,
	})

	utils.SendJSONResponse(w, string(js))
}

func (ar *OAuth2Router) handleSetOAuthSettingsPOST(w http.ResponseWriter, r *http.Request) {
	//Update the settings
	if err := r.ParseForm(); err != nil {
		utils.SendErrorResponse(w, "invalid form data")
		return
	}

	clientID := strings.TrimSpace(r.Form.Get("oauth2ClientId"))
	if clientID == "" {
		utils.SendErrorResponse(w, "oauth2ClientId not found")
		return
	}

	clientSecret := strings.TrimSpace(r.Form.Get("oauth2ClientSecret"))
	if clientSecret == "" {
		utils.SendErrorResponse(w, "oauth2ClientSecret not found")
		return
	}

	codeChallengeMethod := strings.TrimSpace(r.Form.Get("oauth2CodeChallengeMethod"))
	if codeChallengeMethod == "" {
		utils.SendErrorResponse(w, "oauth2CodeChallengeMethod not found")
		return
	}

	cacheDurationStr := strings.TrimSpace(r.Form.Get("oauth2ConfigurationCacheTime"))
	if cacheDurationStr == "" {
		utils.SendErrorResponse(w, "oauth2ConfigurationCacheTime not found")
		return
	}

	wellKnownURL := strings.TrimSpace(r.Form.Get("oauth2WellKnownUrl"))
	serverURL := strings.TrimSpace(r.Form.Get("oauth2ServerUrl"))
	tokenURL := strings.TrimSpace(r.Form.Get("oauth2TokenUrl"))
	userInfoURL := strings.TrimSpace(r.Form.Get("oauth2UserInfoUrl"))
	scopes := strings.TrimSpace(r.Form.Get("oauth2Scopes"))

	if wellKnownURL == "" {
		if serverURL == "" {
			utils.SendErrorResponse(w, "oauth2ServerUrl not found")
			return
		}
		if tokenURL == "" {
			utils.SendErrorResponse(w, "oauth2TokenUrl not found")
			return
		}
		if userInfoURL == "" {
			utils.SendErrorResponse(w, "oauth2UserInfoUrl not found")
			return
		}
		if scopes == "" {
			utils.SendErrorResponse(w, "oauth2Scopes not found")
			return
		}
	}

	parsedDuration, err := time.ParseDuration(cacheDurationStr)
	if err != nil || parsedDuration <= 0 {
		utils.SendErrorResponse(w, "invalid oauth2ConfigurationCacheTime duration")
		return
	}

	client := ar.defaultClient()
	client.ClientID = clientID
	client.ClientSecret = clientSecret
	client.CodeChallengeMethod = codeChallengeMethod
	client.ConfigurationCacheDuration = parsedDuration.String()
	client.WellKnownUrl = wellKnownURL
	client.ServerURL = serverURL
	client.TokenURL = tokenURL
	client.UserInfoURL = userInfoURL
	client.Scopes = scopes

	if ar.options.Database != nil {
		ar.options.Database.Write("oauth2", "oauth2WellKnownUrl", client.WellKnownUrl)
		ar.options.Database.Write("oauth2", "oauth2ServerUrl", client.ServerURL)
		ar.options.Database.Write("oauth2", "oauth2TokenUrl", client.TokenURL)
		ar.options.Database.Write("oauth2", "oauth2UserInfoUrl", client.UserInfoURL)
		ar.options.Database.Write("oauth2", "oauth2ClientId", client.ClientID)
		ar.options.Database.Write("oauth2", "oauth2ClientSecret", client.ClientSecret)
		ar.options.Database.Write("oauth2", "oauth2Scopes", client.Scopes)
		ar.options.Database.Write("oauth2", "oauth2CodeChallengeMethod", client.CodeChallengeMethod)
		ar.options.Database.Write("oauth2", "oauth2ConfigurationCacheTime", &parsedDuration)
	}

	ar.defaultCacheDuration = parsedDuration
	ar.options.DefaultCacheDuration = parsedDuration

	if ar.options.ConfigCache != nil {
		ar.options.ConfigCache.DeleteAll()
	}

	utils.SendOK(w)
}

func (ar *OAuth2Router) handleSetOAuthSettingsDELETE(w http.ResponseWriter, r *http.Request) {
	client := ar.defaultClient()
	*client = ClientConfig{}

	if ar.options.Database != nil {
		ar.options.Database.Delete("oauth2", "oauth2WellKnownUrl")
		ar.options.Database.Delete("oauth2", "oauth2ServerUrl")
		ar.options.Database.Delete("oauth2", "oauth2TokenUrl")
		ar.options.Database.Delete("oauth2", "oauth2UserInfoUrl")
		ar.options.Database.Delete("oauth2", "oauth2ClientId")
		ar.options.Database.Delete("oauth2", "oauth2ClientSecret")
		ar.options.Database.Delete("oauth2", "oauth2Scopes")
		ar.options.Database.Delete("oauth2", "oauth2CodeChallengeMethod")
		ar.options.Database.Delete("oauth2", "oauth2ConfigurationCacheTime")
	}

	ar.defaultCacheDuration = DefaultOAuth2ConfigCacheTime
	ar.options.DefaultCacheDuration = DefaultOAuth2ConfigCacheTime

	if ar.options.ConfigCache != nil {
		ar.options.ConfigCache.DeleteAll()
	}

	utils.SendOK(w)
}

func (ar *OAuth2Router) fetchOAuth2Configuration(config *oauth2.Config, clientCfg *ClientConfig) (*oauth2.Config, string, error) {
	req, err := http.NewRequest(http.MethodGet, clientCfg.WellKnownUrl, nil)
	if err != nil {
		return nil, "", err
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	oidcDiscoveryDocument := OIDCDiscoveryDocument{}
	if err := json.NewDecoder(resp.Body).Decode(&oidcDiscoveryDocument); err != nil {
		return nil, "", err
	}

	if len(config.Scopes) == 0 {
		config.Scopes = oidcDiscoveryDocument.ScopesSupported
	}

	if config.Endpoint.AuthURL == "" {
		config.Endpoint.AuthURL = oidcDiscoveryDocument.AuthorizationEndpoint
	}

	if config.Endpoint.TokenURL == "" {
		config.Endpoint.TokenURL = oidcDiscoveryDocument.TokenEndpoint
	}

	userInfoURL := clientCfg.UserInfoURL
	if userInfoURL == "" {
		userInfoURL = oidcDiscoveryDocument.UserinfoEndpoint
	}

	return config, userInfoURL, nil
}

func (ar *OAuth2Router) newOAuth2Conf(redirectUrl string, clientCfg *ClientConfig) (*oauth2.Config, string, error) {
	config := &oauth2.Config{
		ClientID:     clientCfg.ClientID,
		ClientSecret: clientCfg.ClientSecret,
		RedirectURL:  redirectUrl,
		Endpoint: oauth2.Endpoint{
			AuthURL:  clientCfg.ServerURL,
			TokenURL: clientCfg.TokenURL,
		},
		Scopes: clientCfg.ScopeList(),
	}

	userInfoURL := clientCfg.UserInfoURL

	if clientCfg.WellKnownUrl != "" && (config.Endpoint.AuthURL == "" || config.Endpoint.TokenURL == "" || userInfoURL == "") {
		var err error
		config, userInfoURL, err = ar.fetchOAuth2Configuration(config, clientCfg)
		if err != nil {
			return nil, "", err
		}
	}

	return config, userInfoURL, nil
}

// HandleOAuth2Auth is the internal handler for OAuth authentication
// Set useHTTPS to true if your OAuth server is using HTTPS
// Set OAuthURL to the URL of the OAuth server, e.g. OAuth.example.com
func (ar *OAuth2Router) HandleOAuth2Auth(w http.ResponseWriter, r *http.Request, endpointCfg *ClientConfig) error {
	const callbackPrefix = "/internal/oauth2"
	const tokenCookie = "z-token"
	const verifierCookie = "z-verifier"

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}

	reqURL := scheme + "://" + r.Host + r.RequestURI
	effectiveConfig := ar.buildEffectiveClientConfig(endpointCfg)
	if !effectiveConfig.IsUsable() {
		if ar.options.Logger != nil {
			ar.options.Logger.PrintAndLog("OAuth2Router", "Invalid OAuth2 configuration", nil)
		}
		w.WriteHeader(http.StatusInternalServerError)
		return errors.New("invalid OAuth2 configuration")
	}

	cacheKey := strings.ToLower(r.Host)
	signature := effectiveConfig.Signature()
	var cached *cachedOAuthConfig
	if ar.options.ConfigCache != nil {
		if item := ar.options.ConfigCache.Get(cacheKey); item != nil {
			if value := item.Value(); value != nil && value.Signature == signature {
				cached = value
			}
		}
	}

	if cached == nil {
		oauthConfig, userInfoURL, err := ar.newOAuth2Conf(scheme+"://"+r.Host+callbackPrefix, effectiveConfig)
		if err != nil {
			if ar.options.Logger != nil {
				ar.options.Logger.PrintAndLog("OAuth2Router", "Failed to fetch OIDC configuration", err)
			}
			w.WriteHeader(http.StatusInternalServerError)
			return errors.New("failed to fetch OIDC configuration")
		}
		if oauthConfig == nil || userInfoURL == "" {
			if ar.options.Logger != nil {
				ar.options.Logger.PrintAndLog("OAuth2Router", "Invalid OAuth2 configuration", nil)
			}
			w.WriteHeader(http.StatusInternalServerError)
			return errors.New("invalid OAuth2 configuration")
		}

		cached = &cachedOAuthConfig{
			Config:              oauthConfig,
			UserInfoURL:         userInfoURL,
			CodeChallengeMethod: effectiveConfig.NormalizedCodeChallengeMethod(),
			Signature:           signature,
		}

		if ar.options.ConfigCache != nil {
			ttl := effectiveConfig.CacheDuration(ar.defaultCacheDuration)
			ar.options.ConfigCache.Set(cacheKey, cached, ttl)
		}
	}

	oauthConfig := cached.Config
	userInfoURL := cached.UserInfoURL
	codeChallengeMethod := strings.ToUpper(strings.TrimSpace(cached.CodeChallengeMethod))

	if oauthConfig == nil || oauthConfig.Endpoint.AuthURL == "" || oauthConfig.Endpoint.TokenURL == "" || userInfoURL == "" {
		if ar.options.Logger != nil {
			ar.options.Logger.PrintAndLog("OAuth2Router", "Invalid OAuth2 configuration", nil)
		}
		w.WriteHeader(http.StatusInternalServerError)
		return errors.New("invalid OAuth2 configuration")
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if r.Method == http.MethodGet && strings.HasPrefix(r.RequestURI, callbackPrefix) && code != "" && state != "" {
		ctx := context.Background()
		var authCodeOptions []oauth2.AuthCodeOption
		if codeChallengeMethod == "PKCE" || codeChallengeMethod == "PKCE_S256" {
			verifierCookie, err := r.Cookie(verifierCookie)
			if err != nil || verifierCookie.Value == "" {
				if ar.options.Logger != nil {
					ar.options.Logger.PrintAndLog("OAuth2Router", "Read OAuth2 verifier cookie failed", err)
				}
				w.WriteHeader(http.StatusUnauthorized)
				return errors.New("unauthorized")
			}
			authCodeOptions = append(authCodeOptions, oauth2.VerifierOption(verifierCookie.Value))
		}
		token, err := oauthConfig.Exchange(ctx, code, authCodeOptions...)
		if err != nil {
			if ar.options.Logger != nil {
				ar.options.Logger.PrintAndLog("OAuth2", "Token exchange failed", err)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return errors.New("unauthorized")
		}
		if !token.Valid() {
			if ar.options.Logger != nil {
				ar.options.Logger.PrintAndLog("OAuth2", "Invalid token", err)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return errors.New("unauthorized")
		}

		cookieExpiry := token.Expiry
		if cookieExpiry.IsZero() || cookieExpiry.Before(time.Now()) {
			cookieExpiry = time.Now().Add(time.Hour)
		}
		cookie := http.Cookie{Name: tokenCookie, Value: token.AccessToken, Path: "/", Expires: cookieExpiry}
		if scheme == "https" {
			cookie.Secure = true
			cookie.SameSite = http.SameSiteLaxMode
		}
		w.Header().Add("Set-Cookie", cookie.String())

		if codeChallengeMethod == "PKCE" || codeChallengeMethod == "PKCE_S256" {
			cookie := http.Cookie{Name: verifierCookie, Value: "", Path: "/", Expires: time.Now().Add(-time.Hour)}
			if scheme == "https" {
				cookie.Secure = true
				cookie.SameSite = http.SameSiteLaxMode
			}
			w.Header().Add("Set-Cookie", cookie.String())
		}

		location := strings.TrimPrefix(state, "/internal/")
		decodedLocation, err := url.PathUnescape(location)
		if err == nil && (strings.HasPrefix(decodedLocation, "http://") || strings.HasPrefix(decodedLocation, "https://")) {
			http.Redirect(w, r, decodedLocation, http.StatusTemporaryRedirect)
		} else {
			http.Redirect(w, r, state, http.StatusTemporaryRedirect)
		}

		return errors.New("authorized")
	}

	unauthorized := false
	cookie, err := r.Cookie(tokenCookie)
	if err == nil {
		if cookie.Value == "" {
			unauthorized = true
		} else {
			ctx := context.Background()
			client := oauthConfig.Client(ctx, &oauth2.Token{AccessToken: cookie.Value})
			resp, err := client.Get(userInfoURL)
			if err != nil {
				if ar.options.Logger != nil {
					ar.options.Logger.PrintAndLog("OAuth2", "Failed to get user info", err)
				}
				unauthorized = true
			} else {
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					if ar.options.Logger != nil {
						ar.options.Logger.PrintAndLog("OAuth2", "Failed to get user info", err)
					}
					unauthorized = true
				}
			}
		}
	} else {
		unauthorized = true
	}

	if unauthorized {
		state := url.QueryEscape(reqURL)
		var redirectURL string
		if codeChallengeMethod == "PKCE" || codeChallengeMethod == "PKCE_S256" {
			verifier := oauth2.GenerateVerifier()
			cookie := http.Cookie{Name: verifierCookie, Value: verifier, Path: "/", Expires: time.Now().Add(time.Hour)}
			if scheme == "https" {
				cookie.Secure = true
				cookie.SameSite = http.SameSiteLaxMode
			}
			w.Header().Add("Set-Cookie", cookie.String())

			if codeChallengeMethod == "PKCE" {
				redirectURL = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("code_challenge", verifier))
			} else {
				redirectURL = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(verifier))
			}
		} else {
			redirectURL = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline)
		}

		http.Redirect(w, r, redirectURL, http.StatusFound)
		return errors.New("unauthorized")
	}

	return nil
}

// InvalidateHost removes a cached OAuth2 configuration for the provided host.
func (ar *OAuth2Router) InvalidateHost(host string) {
	if ar == nil || ar.options == nil || ar.options.ConfigCache == nil {
		return
	}
	ar.options.ConfigCache.Delete(strings.ToLower(host))
}

// InvalidateAll clears the cached OAuth2 configurations.
func (ar *OAuth2Router) InvalidateAll() {
	if ar == nil || ar.options == nil || ar.options.ConfigCache == nil {
		return
	}
	ar.options.ConfigCache.DeleteAll()
}
