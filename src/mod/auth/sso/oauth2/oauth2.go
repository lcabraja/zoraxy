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

// OIDCClientConfig represents a single OIDC client configuration
type OIDCClientConfig struct {
	ClientId               string         `json:"clientId"`
	ClientSecret           string         `json:"clientSecret"`
	ServerURL              string         `json:"serverUrl"`
	TokenURL               string         `json:"tokenUrl"`
	WellKnownUrl           string         `json:"wellKnownUrl"`
	UserInfoUrl            string         `json:"userInfoUrl"`
	Scopes                 string         `json:"scopes"`
	CodeChallengeMethod    string         `json:"codeChallengeMethod"`
	ConfigurationCacheTime *time.Duration `json:"configurationCacheTime"`
}

type OAuth2RouterOptions struct {
	OAuth2ServerURL              string //The URL of the OAuth 2.0 server server (deprecated, use clients map)
	OAuth2TokenURL               string //The URL of the OAuth 2.0 token server (deprecated, use clients map)
	OAuth2ClientId               string //The client id for OAuth 2.0 Application (deprecated, use clients map)
	OAuth2ClientSecret           string //The client secret for OAuth 2.0 Application (deprecated, use clients map)
	OAuth2WellKnownUrl           string //The well-known url for OAuth 2.0 server (deprecated, use clients map)
	OAuth2UserInfoUrl            string //The URL of the OAuth 2.0 user info endpoint (deprecated, use clients map)
	OAuth2Scopes                 string //The scopes for OAuth 2.0 Application (deprecated, use clients map)
	OAuth2CodeChallengeMethod    string //The authorization code challenge method (deprecated, use clients map)
	OAuth2ConfigurationCacheTime *time.Duration
	Logger                       *logger.Logger
	Database                     *database.Database
	OAuth2ConfigCache            *ttlcache.Cache[string, *oauth2.Config]
	clients                      map[string]*OIDCClientConfig // Map of client ID to client configuration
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
	options *OAuth2RouterOptions
}

// NewOAuth2Router creates a new OAuth2Router object
func NewOAuth2Router(options *OAuth2RouterOptions) *OAuth2Router {
	options.Database.NewTable("oauth2")
	options.Database.NewTable("oauth2_clients")

	//Read settings from database, if exists (for backward compatibility)
	options.Database.Read("oauth2", "oauth2WellKnownUrl", &options.OAuth2WellKnownUrl)
	options.Database.Read("oauth2", "oauth2ServerUrl", &options.OAuth2ServerURL)
	options.Database.Read("oauth2", "oauth2TokenUrl", &options.OAuth2TokenURL)
	options.Database.Read("oauth2", "oauth2ClientId", &options.OAuth2ClientId)
	options.Database.Read("oauth2", "oauth2ClientSecret", &options.OAuth2ClientSecret)
	options.Database.Read("oauth2", "oauth2UserInfoUrl", &options.OAuth2UserInfoUrl)
	options.Database.Read("oauth2", "oauth2CodeChallengeMethod", &options.OAuth2CodeChallengeMethod)
	options.Database.Read("oauth2", "oauth2Scopes", &options.OAuth2Scopes)
	options.Database.Read("oauth2", "oauth2ConfigurationCacheTime", &options.OAuth2ConfigurationCacheTime)

	// Initialize clients map
	options.clients = make(map[string]*OIDCClientConfig)

	// Load all OIDC clients from database
	ar := &OAuth2Router{
		options: options,
	}
	ar.loadClientsFromDatabase()

	// Migrate legacy single client to clients map if it exists
	if options.OAuth2ClientId != "" && options.OAuth2ClientSecret != "" {
		if _, exists := options.clients[options.OAuth2ClientId]; !exists {
			// Migrate legacy client to new structure
			legacyClient := &OIDCClientConfig{
				ClientId:               options.OAuth2ClientId,
				ClientSecret:           options.OAuth2ClientSecret,
				ServerURL:              options.OAuth2ServerURL,
				TokenURL:               options.OAuth2TokenURL,
				WellKnownUrl:           options.OAuth2WellKnownUrl,
				UserInfoUrl:            options.OAuth2UserInfoUrl,
				Scopes:                 options.OAuth2Scopes,
				CodeChallengeMethod:    options.OAuth2CodeChallengeMethod,
				ConfigurationCacheTime: options.OAuth2ConfigurationCacheTime,
			}
			ar.saveClientToDatabase(legacyClient)
			options.clients[options.OAuth2ClientId] = legacyClient
		}
	}

	if options.OAuth2ConfigurationCacheTime == nil ||
		options.OAuth2ConfigurationCacheTime.Seconds() == 0 {
		cacheTime := DefaultOAuth2ConfigCacheTime
		options.OAuth2ConfigurationCacheTime = &cacheTime
	}

	options.OAuth2ConfigCache = ttlcache.New[string, *oauth2.Config](
		ttlcache.WithTTL[string, *oauth2.Config](*options.OAuth2ConfigurationCacheTime),
	)
	go options.OAuth2ConfigCache.Start()

	return ar
}

// loadClientsFromDatabase loads all OIDC clients from the database
func (ar *OAuth2Router) loadClientsFromDatabase() {
	var clientIds []string
	ar.options.Database.Read("oauth2_clients", "clientIds", &clientIds)
	if clientIds == nil {
		clientIds = []string{}
	}

	for _, clientId := range clientIds {
		var client OIDCClientConfig
		ar.options.Database.Read("oauth2_clients", clientId, &client)
		if client.ClientId != "" {
			ar.options.clients[client.ClientId] = &client
		}
	}
}

// saveClientToDatabase saves an OIDC client configuration to the database
func (ar *OAuth2Router) saveClientToDatabase(client *OIDCClientConfig) {
	ar.options.Database.Write("oauth2_clients", client.ClientId, client)

	// Update the client IDs list
	var clientIds []string
	ar.options.Database.Read("oauth2_clients", "clientIds", &clientIds)
	if clientIds == nil {
		clientIds = []string{}
	}

	// Check if client ID already exists
	exists := false
	for _, id := range clientIds {
		if id == client.ClientId {
			exists = true
			break
		}
	}
	if !exists {
		clientIds = append(clientIds, client.ClientId)
		ar.options.Database.Write("oauth2_clients", "clientIds", clientIds)
	}
}

// deleteClientFromDatabase removes an OIDC client configuration from the database
func (ar *OAuth2Router) deleteClientFromDatabase(clientId string) {
	ar.options.Database.Delete("oauth2_clients", clientId)

	// Update the client IDs list
	var clientIds []string
	ar.options.Database.Read("oauth2_clients", "clientIds", &clientIds)
	if clientIds == nil {
		return
	}

	newClientIds := []string{}
	for _, id := range clientIds {
		if id != clientId {
			newClientIds = append(newClientIds, id)
		}
	}
	ar.options.Database.Write("oauth2_clients", "clientIds", newClientIds)
}

// getClientConfig returns the OIDC client configuration for the given client ID
// If clientId is empty or not found, returns the default/legacy client config
func (ar *OAuth2Router) getClientConfig(clientId string) *OIDCClientConfig {
	if clientId == "" {
		// Return legacy/default client config
		if ar.options.OAuth2ClientId != "" {
			return &OIDCClientConfig{
				ClientId:               ar.options.OAuth2ClientId,
				ClientSecret:           ar.options.OAuth2ClientSecret,
				ServerURL:              ar.options.OAuth2ServerURL,
				TokenURL:               ar.options.OAuth2TokenURL,
				WellKnownUrl:           ar.options.OAuth2WellKnownUrl,
				UserInfoUrl:            ar.options.OAuth2UserInfoUrl,
				Scopes:                 ar.options.OAuth2Scopes,
				CodeChallengeMethod:    ar.options.OAuth2CodeChallengeMethod,
				ConfigurationCacheTime: ar.options.OAuth2ConfigurationCacheTime,
			}
		}
		return nil
	}

	if client, exists := ar.options.clients[clientId]; exists {
		return client
	}

	// Fallback to legacy config if client not found
	if ar.options.OAuth2ClientId != "" {
		return &OIDCClientConfig{
			ClientId:               ar.options.OAuth2ClientId,
			ClientSecret:           ar.options.OAuth2ClientSecret,
			ServerURL:              ar.options.OAuth2ServerURL,
			TokenURL:               ar.options.OAuth2TokenURL,
			WellKnownUrl:           ar.options.OAuth2WellKnownUrl,
			UserInfoUrl:            ar.options.OAuth2UserInfoUrl,
			Scopes:                 ar.options.OAuth2Scopes,
			CodeChallengeMethod:    ar.options.OAuth2CodeChallengeMethod,
			ConfigurationCacheTime: ar.options.OAuth2ConfigurationCacheTime,
		}
	}

	return nil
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
	js, _ := json.Marshal(map[string]interface{}{
		"oauth2WellKnownUrl":           ar.options.OAuth2WellKnownUrl,
		"oauth2ServerUrl":              ar.options.OAuth2ServerURL,
		"oauth2TokenUrl":               ar.options.OAuth2TokenURL,
		"oauth2UserInfoUrl":            ar.options.OAuth2UserInfoUrl,
		"oauth2Scopes":                 ar.options.OAuth2Scopes,
		"oauth2ClientSecret":           ar.options.OAuth2ClientSecret,
		"oauth2ClientId":               ar.options.OAuth2ClientId,
		"oauth2CodeChallengeMethod":    ar.options.OAuth2CodeChallengeMethod,
		"oauth2ConfigurationCacheTime": ar.options.OAuth2ConfigurationCacheTime.String(),
	})

	utils.SendJSONResponse(w, string(js))
}

func (ar *OAuth2Router) handleSetOAuthSettingsPOST(w http.ResponseWriter, r *http.Request) {
	//Update the settings
	var oauth2ServerUrl, oauth2TokenURL, oauth2Scopes, oauth2UserInfoUrl, oauth2CodeChallengeMethod string
	var oauth2ConfigurationCacheTime *time.Duration

	oauth2ClientId, err := utils.PostPara(r, "oauth2ClientId")
	if err != nil {
		utils.SendErrorResponse(w, "oauth2ClientId not found")
		return
	}

	oauth2ClientSecret, err := utils.PostPara(r, "oauth2ClientSecret")
	if err != nil {
		utils.SendErrorResponse(w, "oauth2ClientSecret not found")
		return
	}

	oauth2CodeChallengeMethod, err = utils.PostPara(r, "oauth2CodeChallengeMethod")
	if err != nil {
		utils.SendErrorResponse(w, "oauth2CodeChallengeMethod not found")
		return
	}

	oauth2ConfigurationCacheTime, err = utils.PostDuration(r, "oauth2ConfigurationCacheTime")
	if err != nil {
		utils.SendErrorResponse(w, "oauth2ConfigurationCacheTime not found")
		return
	}

	oauth2WellKnownUrl, err := utils.PostPara(r, "oauth2WellKnownUrl")
	if err != nil {
		oauth2ServerUrl, err = utils.PostPara(r, "oauth2ServerUrl")
		if err != nil {
			utils.SendErrorResponse(w, "oauth2ServerUrl not found")
			return
		}

		oauth2TokenURL, err = utils.PostPara(r, "oauth2TokenUrl")
		if err != nil {
			utils.SendErrorResponse(w, "oauth2TokenUrl not found")
			return
		}

		oauth2UserInfoUrl, err = utils.PostPara(r, "oauth2UserInfoUrl")
		if err != nil {
			utils.SendErrorResponse(w, "oauth2UserInfoUrl not found")
			return
		}

		oauth2Scopes, err = utils.PostPara(r, "oauth2Scopes")
		if err != nil {
			utils.SendErrorResponse(w, "oauth2Scopes not found")
			return
		}
	} else {
		oauth2Scopes, _ = utils.PostPara(r, "oauth2Scopes")
	}

	//Write changes to runtime
	ar.options.OAuth2WellKnownUrl = oauth2WellKnownUrl
	ar.options.OAuth2ServerURL = oauth2ServerUrl
	ar.options.OAuth2TokenURL = oauth2TokenURL
	ar.options.OAuth2UserInfoUrl = oauth2UserInfoUrl
	ar.options.OAuth2ClientId = oauth2ClientId
	ar.options.OAuth2ClientSecret = oauth2ClientSecret
	ar.options.OAuth2Scopes = oauth2Scopes
	ar.options.OAuth2CodeChallengeMethod = oauth2CodeChallengeMethod
	ar.options.OAuth2ConfigurationCacheTime = oauth2ConfigurationCacheTime

	//Write changes to database
	ar.options.Database.Write("oauth2", "oauth2WellKnownUrl", oauth2WellKnownUrl)
	ar.options.Database.Write("oauth2", "oauth2ServerUrl", oauth2ServerUrl)
	ar.options.Database.Write("oauth2", "oauth2TokenUrl", oauth2TokenURL)
	ar.options.Database.Write("oauth2", "oauth2UserInfoUrl", oauth2UserInfoUrl)
	ar.options.Database.Write("oauth2", "oauth2ClientId", oauth2ClientId)
	ar.options.Database.Write("oauth2", "oauth2ClientSecret", oauth2ClientSecret)
	ar.options.Database.Write("oauth2", "oauth2Scopes", oauth2Scopes)
	ar.options.Database.Write("oauth2", "oauth2CodeChallengeMethod", oauth2CodeChallengeMethod)
	ar.options.Database.Write("oauth2", "oauth2ConfigurationCacheTime", oauth2ConfigurationCacheTime)

	// Flush caches
	ar.options.OAuth2ConfigCache.DeleteAll()

	utils.SendOK(w)
}

// HandleOIDCClients manages multiple OIDC client configurations
func (ar *OAuth2Router) HandleOIDCClients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ar.handleListOIDCClients(w, r)
	case http.MethodPost:
		ar.handleCreateOrUpdateOIDCClient(w, r)
	case http.MethodDelete:
		ar.handleDeleteOIDCClient(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleListOIDCClients returns a list of all configured OIDC clients
func (ar *OAuth2Router) handleListOIDCClients(w http.ResponseWriter, r *http.Request) {
	clientId := r.URL.Query().Get("clientId")
	if clientId != "" {
		// Return specific client
		client := ar.getClientConfig(clientId)
		if client == nil {
			utils.SendErrorResponse(w, "OIDC client not found")
			return
		}
		// Don't send the secret in the response
		safeClient := *client
		safeClient.ClientSecret = ""
		js, _ := json.Marshal(safeClient)
		utils.SendJSONResponse(w, string(js))
		return
	}

	// Return all clients
	clients := make([]OIDCClientConfig, 0)
	for _, client := range ar.options.clients {
		// Don't send secrets in the response
		safeClient := *client
		safeClient.ClientSecret = ""
		clients = append(clients, safeClient)
	}
	js, _ := json.Marshal(clients)
	utils.SendJSONResponse(w, string(js))
}

// handleCreateOrUpdateOIDCClient creates or updates an OIDC client configuration
func (ar *OAuth2Router) handleCreateOrUpdateOIDCClient(w http.ResponseWriter, r *http.Request) {
	clientId, err := utils.PostPara(r, "clientId")
	if err != nil {
		utils.SendErrorResponse(w, "clientId not found")
		return
	}

	clientSecret, err := utils.PostPara(r, "clientSecret")
	if err != nil {
		// If updating existing client and secret not provided, keep existing secret
		if existingClient, exists := ar.options.clients[clientId]; exists {
			clientSecret = existingClient.ClientSecret
		} else {
			utils.SendErrorResponse(w, "clientSecret not found (required for new clients)")
			return
		}
	}

	codeChallengeMethod, err := utils.PostPara(r, "codeChallengeMethod")
	if err != nil {
		codeChallengeMethod = "plain"
	}

	configurationCacheTime, err := utils.PostDuration(r, "configurationCacheTime")
	if err != nil {
		// Use default if not provided
		cacheTime := DefaultOAuth2ConfigCacheTime
		configurationCacheTime = &cacheTime
	}

	wellKnownUrl, err := utils.PostPara(r, "wellKnownUrl")
	if err != nil {
		wellKnownUrl = ""
	}

	var serverUrl, tokenUrl, userInfoUrl, scopes string
	if wellKnownUrl == "" {
		serverUrl, err = utils.PostPara(r, "serverUrl")
		if err != nil {
			utils.SendErrorResponse(w, "serverUrl not found (required when wellKnownUrl is not provided)")
			return
		}

		tokenUrl, err = utils.PostPara(r, "tokenUrl")
		if err != nil {
			utils.SendErrorResponse(w, "tokenUrl not found (required when wellKnownUrl is not provided)")
			return
		}

		userInfoUrl, err = utils.PostPara(r, "userInfoUrl")
		if err != nil {
			utils.SendErrorResponse(w, "userInfoUrl not found (required when wellKnownUrl is not provided)")
			return
		}

		scopes, err = utils.PostPara(r, "scopes")
		if err != nil {
			utils.SendErrorResponse(w, "scopes not found (required when wellKnownUrl is not provided)")
			return
		}
	} else {
		serverUrl, _ = utils.PostPara(r, "serverUrl")
		tokenUrl, _ = utils.PostPara(r, "tokenUrl")
		userInfoUrl, _ = utils.PostPara(r, "userInfoUrl")
		scopes, _ = utils.PostPara(r, "scopes")
	}

	client := &OIDCClientConfig{
		ClientId:               clientId,
		ClientSecret:           clientSecret,
		ServerURL:              serverUrl,
		TokenURL:               tokenUrl,
		WellKnownUrl:           wellKnownUrl,
		UserInfoUrl:            userInfoUrl,
		Scopes:                 scopes,
		CodeChallengeMethod:    codeChallengeMethod,
		ConfigurationCacheTime: configurationCacheTime,
	}

	ar.options.clients[clientId] = client
	ar.saveClientToDatabase(client)

	// Clear cache for this client
	ar.options.OAuth2ConfigCache.DeleteAll()

	utils.SendOK(w)
}

// handleDeleteOIDCClient deletes an OIDC client configuration
func (ar *OAuth2Router) handleDeleteOIDCClient(w http.ResponseWriter, r *http.Request) {
	clientId, err := utils.PostPara(r, "clientId")
	if err != nil {
		utils.SendErrorResponse(w, "clientId not found")
		return
	}

	if _, exists := ar.options.clients[clientId]; !exists {
		utils.SendErrorResponse(w, "OIDC client not found")
		return
	}

	delete(ar.options.clients, clientId)
	ar.deleteClientFromDatabase(clientId)

	// Clear cache
	ar.options.OAuth2ConfigCache.DeleteAll()

	utils.SendOK(w)
}

func (ar *OAuth2Router) handleSetOAuthSettingsDELETE(w http.ResponseWriter, r *http.Request) {
	ar.options.OAuth2WellKnownUrl = ""
	ar.options.OAuth2ServerURL = ""
	ar.options.OAuth2TokenURL = ""
	ar.options.OAuth2UserInfoUrl = ""
	ar.options.OAuth2ClientId = ""
	ar.options.OAuth2ClientSecret = ""
	ar.options.OAuth2Scopes = ""
	ar.options.OAuth2CodeChallengeMethod = ""

	ar.options.Database.Delete("oauth2", "oauth2WellKnownUrl")
	ar.options.Database.Delete("oauth2", "oauth2ServerUrl")
	ar.options.Database.Delete("oauth2", "oauth2TokenUrl")
	ar.options.Database.Delete("oauth2", "oauth2UserInfoUrl")
	ar.options.Database.Delete("oauth2", "oauth2ClientId")
	ar.options.Database.Delete("oauth2", "oauth2ClientSecret")
	ar.options.Database.Delete("oauth2", "oauth2Scopes")
	ar.options.Database.Delete("oauth2", "oauth2CodeChallengeMethod")
	ar.options.Database.Delete("oauth2", "oauth2ConfigurationCacheTime")

	utils.SendOK(w)
}

func (ar *OAuth2Router) fetchOAuth2Configuration(config *oauth2.Config, wellKnownUrl string, userInfoUrl *string) (*oauth2.Config, error) {
	req, err := http.NewRequest("GET", wellKnownUrl, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{}
	if resp, err := client.Do(req); err != nil {
		return nil, err
	} else {
		defer resp.Body.Close()
		oidcDiscoveryDocument := OIDCDiscoveryDocument{}
		if err := json.NewDecoder(resp.Body).Decode(&oidcDiscoveryDocument); err != nil {
			return nil, err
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

		if userInfoUrl != nil && *userInfoUrl == "" {
			*userInfoUrl = oidcDiscoveryDocument.UserinfoEndpoint
		}

	}
	return config, nil
}

func (ar *OAuth2Router) newOAuth2Conf(redirectUrl string, clientConfig *OIDCClientConfig) (*oauth2.Config, error) {
	if clientConfig == nil {
		return nil, errors.New("client configuration is nil")
	}

	config := &oauth2.Config{
		ClientID:     clientConfig.ClientId,
		ClientSecret: clientConfig.ClientSecret,
		RedirectURL:  redirectUrl,
		Endpoint: oauth2.Endpoint{
			AuthURL:  clientConfig.ServerURL,
			TokenURL: clientConfig.TokenURL,
		},
	}
	if clientConfig.Scopes != "" {
		config.Scopes = strings.Split(clientConfig.Scopes, ",")
	}
	if clientConfig.WellKnownUrl != "" && (config.Endpoint.AuthURL == "" || config.Endpoint.TokenURL == "" ||
		clientConfig.UserInfoUrl == "") {
		return ar.fetchOAuth2Configuration(config, clientConfig.WellKnownUrl, &clientConfig.UserInfoUrl)
	}
	return config, nil
}

// HandleOAuth2Auth is the internal handler for OAuth authentication
// Set useHTTPS to true if your OAuth server is using HTTPS
// Set OAuthURL to the URL of the OAuth server, e.g. OAuth.example.com
// clientId parameter specifies which OIDC client configuration to use. If empty, uses default/legacy client.
func (ar *OAuth2Router) HandleOAuth2Auth(w http.ResponseWriter, r *http.Request, clientId string) error {
	const callbackPrefix = "/internal/oauth2"
	const tokenCookie = "z-token"
	const verifierCookie = "z-verifier"
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}

	// Get the client configuration
	clientConfig := ar.getClientConfig(clientId)
	if clientConfig == nil {
		ar.options.Logger.PrintAndLog("OAuth2Router", "OIDC client configuration not found for clientId: "+clientId, nil)
		w.WriteHeader(500)
		return errors.New("OIDC client configuration not found")
	}

	reqUrl := scheme + "://" + r.Host + r.RequestURI
	// Use host + clientId as cache key to support multiple clients per domain
	cacheKey := r.Host + ":" + clientId
	if clientId == "" {
		cacheKey = r.Host
	}

	oauthConfigCache, _ := ar.options.OAuth2ConfigCache.GetOrSetFunc(cacheKey, func() *oauth2.Config {
		oauthConfig, err := ar.newOAuth2Conf(scheme+"://"+r.Host+callbackPrefix, clientConfig)
		if err != nil {
			ar.options.Logger.PrintAndLog("OAuth2Router", "Failed to fetch OIDC configuration:", err)
			return nil
		}
		return oauthConfig
	})

	oauthConfig := oauthConfigCache.Value()
	if oauthConfig == nil {
		w.WriteHeader(500)
		return errors.New("failed to fetch OIDC configuration")
	}

	if oauthConfig.Endpoint.AuthURL == "" || oauthConfig.Endpoint.TokenURL == "" || clientConfig.UserInfoUrl == "" {
		ar.options.Logger.PrintAndLog("OAuth2Router", "Invalid OAuth2 configuration", nil)
		w.WriteHeader(500)
		return errors.New("invalid OAuth2 configuration")
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if r.Method == http.MethodGet && strings.HasPrefix(r.RequestURI, callbackPrefix) && code != "" && state != "" {
		ctx := context.Background()
		var authCodeOptions []oauth2.AuthCodeOption
		if clientConfig.CodeChallengeMethod == "PKCE" || clientConfig.CodeChallengeMethod == "PKCE_S256" {
			verifierCookie, err := r.Cookie(verifierCookie)
			if err != nil || verifierCookie.Value == "" {
				ar.options.Logger.PrintAndLog("OAuth2Router", "Read OAuth2 verifier cookie failed", err)
				w.WriteHeader(401)
				return errors.New("unauthorized")
			}
			authCodeOptions = append(authCodeOptions, oauth2.VerifierOption(verifierCookie.Value))
		}
		token, err := oauthConfig.Exchange(ctx, code, authCodeOptions...)
		if err != nil {
			ar.options.Logger.PrintAndLog("OAuth2", "Token exchange failed", err)
			w.WriteHeader(401)
			return errors.New("unauthorized")
		}
		if !token.Valid() {
			ar.options.Logger.PrintAndLog("OAuth2", "Invalid token", err)
			w.WriteHeader(401)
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

		if clientConfig.CodeChallengeMethod == "PKCE" || clientConfig.CodeChallengeMethod == "PKCE_S256" {
			cookie := http.Cookie{Name: verifierCookie, Value: "", Path: "/", Expires: time.Now().Add(-time.Hour * 1)}
			if scheme == "https" {
				cookie.Secure = true
				cookie.SameSite = http.SameSiteLaxMode
			}
			w.Header().Add("Set-Cookie", cookie.String())
		}

		//Fix for #695
		location := strings.TrimPrefix(state, "/internal/")
		//Check if the location starts with http:// or https://. if yes, this is full URL
		decodedLocation, err := url.PathUnescape(location)
		if err == nil && (strings.HasPrefix(decodedLocation, "http://") || strings.HasPrefix(decodedLocation, "https://")) {
			//Redirect to the full URL
			http.Redirect(w, r, decodedLocation, http.StatusTemporaryRedirect)
		} else {
			//Redirect to a relative path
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
			req, err := client.Get(clientConfig.UserInfoUrl)
			if err != nil {
				ar.options.Logger.PrintAndLog("OAuth2", "Failed to get user info", err)
				unauthorized = true
			}
			defer req.Body.Close()
			if req.StatusCode != http.StatusOK {
				ar.options.Logger.PrintAndLog("OAuth2", "Failed to get user info", err)
				unauthorized = true
			}
		}
	} else {
		unauthorized = true
	}
	if unauthorized {
		state := url.QueryEscape(reqUrl)
		var url string
		if clientConfig.CodeChallengeMethod == "PKCE" || clientConfig.CodeChallengeMethod == "PKCE_S256" {
			cookie := http.Cookie{Name: verifierCookie, Value: oauth2.GenerateVerifier(), Path: "/", Expires: time.Now().Add(time.Hour * 1)}
			if scheme == "https" {
				cookie.Secure = true
				cookie.SameSite = http.SameSiteLaxMode
			}

			w.Header().Add("Set-Cookie", cookie.String())

			if clientConfig.CodeChallengeMethod == "PKCE" {
				url = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("code_challenge", cookie.Value))
			} else {
				url = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(cookie.Value))
			}
		} else {
			url = oauthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline)
		}

		http.Redirect(w, r, url, http.StatusFound)

		return errors.New("unauthorized")
	}
	return nil
}
