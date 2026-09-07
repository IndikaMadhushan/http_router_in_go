package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	AuthType = "jwt"

	defaultTokenCacheMaxSize = 100_000
	defaultTokenCacheTtl     = 5 * time.Minute
	defaultNegativeCacheTtl  = 30 * time.Second
)

var errTokenExpired = errors.New("token expired")

var standardJWTClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true,
	"exp": true, "nbf": true, "iat": true, "jti": true,
	"scope": true, "scp": true,
}

var supportedAlgorithms = []string{"RS256", "PS256", "ES256"}

const defaultScopeClaimSeparator = " "

func signatureKeyFunc(pubKey crypto.PublicKey) jwt.Keyfunc {
	return func(token *jwt.Token) (interface{}, error) {
		switch pubKey.(type) {
		case *rsa.PublicKey:
			switch token.Method.(type) {
			case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
				return pubKey, nil
			}
		case *ecdsa.PublicKey:
			if _, ok := token.Method.(*jwt.SigningMethodECDSA); ok {
				return pubKey, nil
			}
		}
		return nil, fmt.Errorf("signing method %q not permitted for key type %T", token.Header["alg"], pubKey)
	}
}

type JwtAuthPolicy struct {
	cacheMutex sync.RWMutex
	cacheStore map[string]*CachedJWKS
	cacheTTLs  map[string]time.Time
	httpClient *http.Client

	tokenCacheMu   sync.RWMutex
	tokenCache     *InMemoryCache[cachedVerdict]
	tokenCacheSize int
}

type CachedJWKS struct {
	Keys map[string]crypto.PublicKey
}

type cachedVerdict struct {
	ok        bool
	claims    jwt.MapClaims
	scopes    []string
	reason    string
	expiresAt time.Time
}

type KeyManager struct {
	Name                string
	Issuer              string
	JWKS                *JWKSConfig
	ScopeClaim          string
	ScopeClaimSeparator string
}

type JWKSConfig struct {
	Remote *RemoteJWKS
	Local  *LocalCert
}

type RemoteJWKS struct {
	URI             string
	CertificatePath string
	SkipTlsVerify   bool
	tlsConfig       *tls.Config
}

type LocalCert struct {
	Inline          string
	CertificatePath string
	PublicKey       crypto.PublicKey
}

type JWKSKeySet struct {
	Keys []JWKSKey `json:"keys"`
}

type JWKSKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

var ins = &JwtAuthPolicy{
	cacheStore: make(map[string]*CachedJWKS),
	cacheTTLs:  make(map[string]time.Time),
	httpClient: &http.Client{
		Timeout: 5 * time.Second,
	},
	tokenCache:     newTokenCache(defaultTokenCacheMaxSize),
	tokenCacheSize: defaultTokenCacheMaxSize,
}

func newTokenCache(maxSize int) *InMemoryCache[cachedVerdict] {
	return NewInMemoryCache[cachedVerdict]("jwt-auth-validated-tokens", maxSize, 0, LRUEvictionPolicy, slog.Default())
}

func (p *JwtAuthPolicy) ensureTokenCache(maxSize int) {
	p.tokenCacheMu.RLock()
	if p.tokenCache != nil && p.tokenCacheSize == maxSize {
		p.tokenCacheMu.RUnlock()
		return
	}
	p.tokenCacheMu.RUnlock()

	p.tokenCacheMu.Lock()
	defer p.tokenCacheMu.Unlock()
	if p.tokenCache != nil && p.tokenCacheSize == maxSize {
		return
	}
	slog.Debug("JWT Auth Policy: Rebuilding token verdict cache due to cacheMaxSize change, all cached verdicts flushed",
		"previousMaxSize", p.tokenCacheSize,
		"newMaxSize", maxSize,
	)
	p.tokenCache = newTokenCache(maxSize)
	p.tokenCacheSize = maxSize
}

func (p *JwtAuthPolicy) currentTokenCache() *InMemoryCache[cachedVerdict] {
	p.tokenCacheMu.RLock()
	defer p.tokenCacheMu.RUnlock()
	return p.tokenCache
}

func (p *JwtAuthPolicy) getCachedVerdict(ctx context.Context, key string) (cachedVerdict, bool) {
	tc := p.currentTokenCache()
	if tc == nil {
		return cachedVerdict{}, false
	}
	cacheKey := CacheKey{Key: key}
	v, ok := tc.Get(ctx, cacheKey)
	if !ok {
		return cachedVerdict{}, false
	}
	if !time.Now().Before(v.expiresAt) {
		slog.Debug("JWT Auth Policy: Cached verdict found but expired, evicting",
			"cacheKey", key,
			"expiresAt", v.expiresAt,
		)
		_ = tc.Delete(ctx, cacheKey)
		return cachedVerdict{}, false
	}
	return v, true
}

func (p *JwtAuthPolicy) putVerdict(ctx context.Context, key string, verdict cachedVerdict) {
	tc := p.currentTokenCache()
	if tc == nil {
		return
	}
	_ = tc.Set(ctx, CacheKey{Key: key}, verdict)
}

func buildTokenCacheKey(fingerprint, token string) string {
	sum := sha256.Sum256([]byte(fingerprint + "\x00" + token))
	return fmt.Sprintf("%x", sum)
}

func tokenConfigFingerprint(apiId, apiName string, keyManagersRaw interface{}, validateIssuer bool, issuers []string, leeway time.Duration) string {
	kmBytes, err := json.Marshal(keyManagersRaw)
	if err != nil {
		kmBytes = []byte(fmt.Sprintf("%v", keyManagersRaw))
	}
	var buf bytes.Buffer
	buf.WriteString(apiId)
	buf.WriteByte('|')
	buf.WriteString(apiName)
	buf.WriteByte('|')
	buf.Write(kmBytes)
	buf.WriteByte('|')
	buf.WriteString(strconv.FormatBool(validateIssuer))
	buf.WriteByte('|')
	buf.WriteString(strings.Join(issuers, ","))
	buf.WriteByte('|')
	buf.WriteString(leeway.String())
	return buf.String()
}

func GetPolicy(
	metadata PolicyMetadata,
	params map[string]interface{},
) (Policy, error) {
	maxSize := getIntParam(params, "cacheMaxSize", defaultTokenCacheMaxSize)
	if maxSize <= 0 {
		maxSize = defaultTokenCacheMaxSize
	}
	ins.ensureTokenCache(maxSize)
	logDeprecatedParamUsage(params)
	return ins, nil
}

func (p *JwtAuthPolicy) Mode() ProcessingMode {
	return ProcessingMode{
		RequestHeaderMode:  HeaderModeProcess,
		RequestBodyMode:    BodyModeSkip,
		ResponseHeaderMode: HeaderModeSkip,
		ResponseBodyMode:   BodyModeSkip,
	}
}

func (p *JwtAuthPolicy) validateTokenWithSignature(tokenString string, unverifiedToken *jwt.Token,
	keyManagers map[string]*KeyManager, userIssuers []string, validateIssuer bool,
	leeway time.Duration, cacheTTL time.Duration, fetchTimeout time.Duration, retryCount int, retryInterval time.Duration) (jwt.MapClaims, *KeyManager, error) {

	unverifiedClaims, ok := unverifiedToken.Claims.(jwt.MapClaims)
	if !ok {
		return nil, nil, fmt.Errorf("invalid token claims format")
	}

	now := time.Now()
	if exp, ok := unverifiedClaims["exp"].(float64); ok {
		expTime := time.Unix(int64(exp), 0)
		if now.After(expTime.Add(leeway)) {
			return nil, nil, errTokenExpired
		}
	}

	if nbf, ok := unverifiedClaims["nbf"].(float64); ok {
		nbfTime := time.Unix(int64(nbf), 0)
		if now.Before(nbfTime.Add(-leeway)) {
			return nil, nil, fmt.Errorf("token not yet valid")
		}
	}

	tokenIssuer := getString(unverifiedClaims["iss"])

	var applicableKeyManagers []*KeyManager
	if len(userIssuers) > 0 {
		seenKeyManagers := make(map[string]struct{})
		for _, userIssuer := range userIssuers {
			if km, ok := keyManagers[userIssuer]; ok {
				if km.Issuer == "" || km.Issuer == tokenIssuer {
					if _, seen := seenKeyManagers[km.Name]; !seen {
						applicableKeyManagers = append(applicableKeyManagers, km)
						seenKeyManagers[km.Name] = struct{}{}
					}
				}
			}
			if tokenIssuer == userIssuer {
				for _, km := range keyManagers {
					if km.Issuer == userIssuer {
						if _, seen := seenKeyManagers[km.Name]; seen {
							continue
						}
						applicableKeyManagers = append(applicableKeyManagers, km)
						seenKeyManagers[km.Name] = struct{}{}
					}
				}
			}
		}
		if len(applicableKeyManagers) == 0 {
			return nil, nil, fmt.Errorf("token issuer '%s' does not match any configured issuer or key manager", tokenIssuer)
		}
	} else if tokenIssuer != "" {
		for _, km := range keyManagers {
			if km.Issuer == tokenIssuer {
				applicableKeyManagers = append(applicableKeyManagers, km)
				break
			}
		}
		if len(applicableKeyManagers) == 0 {
			if validateIssuer {
				for _, km := range keyManagers {
					if km.Issuer == "" {
						applicableKeyManagers = append(applicableKeyManagers, km)
					}
				}
				if len(applicableKeyManagers) == 0 {
					return nil, nil, fmt.Errorf("no key manager configured for token issuer '%s'", tokenIssuer)
				}
			} else {
				for _, km := range keyManagers {
					applicableKeyManagers = append(applicableKeyManagers, km)
				}
			}
		}
	} else {
		if validateIssuer {
			return nil, nil, fmt.Errorf("token does not contain an issuer claim")
		}
		for _, km := range keyManagers {
			applicableKeyManagers = append(applicableKeyManagers, km)
		}
	}

	kid, ok := unverifiedToken.Header["kid"].(string)
	if !ok {
		kid = ""
	}

	parser := jwt.NewParser(jwt.WithLeeway(leeway), jwt.WithValidMethods(supportedAlgorithms))

	var lastErr error
	for _, km := range applicableKeyManagers {
		if km.JWKS == nil {
			continue
		}

		if km.JWKS.Local != nil && km.JWKS.Local.PublicKey != nil {
			verifiedToken, err := parser.ParseWithClaims(tokenString, jwt.MapClaims{}, signatureKeyFunc(km.JWKS.Local.PublicKey))
			if err == nil {
				if claims, ok := verifiedToken.Claims.(jwt.MapClaims); ok {
					return claims, km, nil
				}
			}
			lastErr = fmt.Errorf("signature verification failed with local certificate: %w", err)
			continue
		}

		if km.JWKS.Remote != nil {
			jwks, err := p.fetchJWKSWithRetry(km.JWKS.Remote, cacheTTL, fetchTimeout, retryCount, retryInterval)
			if err != nil {
				lastErr = fmt.Errorf("failed to fetch JWKS from %s: %w", km.JWKS.Remote.URI, err)
				continue
			}

			if kid != "" {
				publicKey, ok := jwks.Keys[kid]
				if !ok {
					lastErr = fmt.Errorf("key id '%s' not found in JWKS from %s", kid, km.JWKS.Remote.URI)
					continue
				}

				verifiedToken, err := parser.ParseWithClaims(tokenString, jwt.MapClaims{}, signatureKeyFunc(publicKey))
				if err != nil {
					lastErr = fmt.Errorf("signature verification failed: %w", err)
					continue
				}
				if claims, ok := verifiedToken.Claims.(jwt.MapClaims); ok {
					return claims, km, nil
				}
			} else {
				for keyId, publicKey := range jwks.Keys {
					verifiedToken, err := parser.ParseWithClaims(tokenString, jwt.MapClaims{}, signatureKeyFunc(publicKey))
					if err == nil {
						if claims, ok := verifiedToken.Claims.(jwt.MapClaims); ok {
							return claims, km, nil
						}
					}
					_ = keyId
				}
				lastErr = fmt.Errorf("token signature verification failed with all keys from %s", km.JWKS.Remote.URI)
			}
		}
	}

	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, fmt.Errorf("unable to verify token signature with available key managers")
}

func (p *JwtAuthPolicy) fetchJWKSWithRetry(remote *RemoteJWKS, cacheTTL time.Duration, fetchTimeout time.Duration, retryCount int, retryInterval time.Duration) (*CachedJWKS, error) {
	if retryCount < 0 {
		return nil, fmt.Errorf("invalid jwks fetch retry count: %d", retryCount)
	}

	p.cacheMutex.RLock()
	if cached, ok := p.cacheStore[remote.URI]; ok {
		if ttl, ok := p.cacheTTLs[remote.URI]; ok && time.Now().Before(ttl) {
			p.cacheMutex.RUnlock()
			return cached, nil
		}
	}
	p.cacheMutex.RUnlock()

	var lastErr error
	for attempt := 0; attempt <= retryCount; attempt++ {
		jwks, err := p.fetchJWKS(remote, fetchTimeout)
		if err == nil {
			p.cacheMutex.Lock()
			p.cacheStore[remote.URI] = jwks
			p.cacheTTLs[remote.URI] = time.Now().Add(cacheTTL)
			p.cacheMutex.Unlock()
			return jwks, nil
		}
		lastErr = err
		if attempt < retryCount {
			time.Sleep(retryInterval)
		}
	}

	if lastErr == nil {
		return nil, fmt.Errorf("failed to fetch JWKS: no fetch attempts executed")
	}
	return nil, lastErr
}

func (p *JwtAuthPolicy) fetchJWKS(remote *RemoteJWKS, fetchTimeout time.Duration) (*CachedJWKS, error) {
	var client *http.Client
	if remote.tlsConfig != nil {
		customTransport := &http.Transport{
			TLSClientConfig: remote.tlsConfig,
		}
		client = &http.Client{
			Transport: customTransport,
			Timeout:   fetchTimeout,
		}
	} else {
		client = &http.Client{
			Timeout: fetchTimeout,
		}
	}

	resp, err := client.Get(remote.URI)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var keySet JWKSKeySet
	if err := json.Unmarshal(body, &keySet); err != nil {
		return nil, fmt.Errorf("failed to parse JWKS: %w", err)
	}

	cachedJWKS := &CachedJWKS{
		Keys: make(map[string]crypto.PublicKey),
	}

	for _, key := range keySet.Keys {
		if key.Kid == "" {
			continue
		}
		if key.Kty == "RSA" {
			publicKey, err := parseRSAPublicKey(key.N, key.E)
			if err != nil {
				continue
			}
			cachedJWKS.Keys[key.Kid] = publicKey
		} else if key.Kty == "EC" {
			publicKey, err := parseECPublicKey(key.Crv, key.X, key.Y)
			if err != nil {
				continue
			}
			cachedJWKS.Keys[key.Kid] = publicKey
		}
	}

	if len(cachedJWKS.Keys) == 0 {
		return nil, fmt.Errorf("no valid public keys found in JWKS")
	}

	return cachedJWKS, nil
}

func extractToken(authHeader, scheme string) string {
	authHeader = strings.TrimSpace(authHeader)
	if scheme != "" {
		parts := strings.Fields(authHeader)
		if len(parts) == 2 && strings.EqualFold(parts[0], scheme) {
			return parts[1]
		}
		return ""
	}
	parts := strings.Fields(authHeader)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) > 1 {
		return parts[1]
	}
	return parts[0]
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := decodeBase64URL(nStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode modulus: %w", err)
	}
	eBytes, err := decodeBase64URL(eStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode exponent: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	e := bytesToInt(eBytes)
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseECPublicKey(crv, xStr, yStr string) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	var ecdhCurve ecdh.Curve
	switch crv {
	case "P-256":
		curve = elliptic.P256()
		ecdhCurve = ecdh.P256()
	case "P-384":
		curve = elliptic.P384()
		ecdhCurve = ecdh.P384()
	case "P-521":
		curve = elliptic.P521()
		ecdhCurve = ecdh.P521()
	default:
		return nil, fmt.Errorf("unsupported EC curve: %q", crv)
	}

	xBytes, err := decodeBase64URL(xStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode EC x coordinate: %w", err)
	}
	yBytes, err := decodeBase64URL(yStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode EC y coordinate: %w", err)
	}

	byteLen := (curve.Params().BitSize + 7) / 8
	point := make([]byte, 1+2*byteLen)
	point[0] = 0x04
	copy(point[1:1+byteLen], xBytes)
	copy(point[1+byteLen:], yBytes)
	if _, err := ecdhCurve.NewPublicKey(point); err != nil {
		return nil, fmt.Errorf("EC point is not on curve %q: %w", crv, err)
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)

	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	return base64.StdEncoding.DecodeString(s)
}

func bytesToInt(b []byte) int {
	result := 0
	for _, byte := range b {
		result = (result << 8) | int(byte)
	}
	return result
}

func parseAudience(audClaim interface{}) []string {
	if audStr, ok := audClaim.(string); ok {
		return []string{audStr}
	}
	if audArr, ok := audClaim.([]interface{}); ok {
		var result []string
		for _, a := range audArr {
			if aStr, ok := a.(string); ok {
				result = append(result, aStr)
			}
		}
		return result
	}
	return []string{}
}

func parseScopes(scopeClaim, scpClaim interface{}) []string {
	var scopes []string
	if scopeStr, ok := scopeClaim.(string); ok {
		scopes = append(scopes, strings.Fields(scopeStr)...)
	}
	if scpArr, ok := scpClaim.([]interface{}); ok {
		for _, s := range scpArr {
			if sStr, ok := s.(string); ok {
				scopes = append(scopes, sStr)
			}
		}
	}
	return scopes
}

func resolveScopes(claims jwt.MapClaims, km *KeyManager) []string {
	if km != nil && km.ScopeClaim != "" {
		return parseScopeClaim(claims[km.ScopeClaim], km.ScopeClaimSeparator)
	}
	return parseScopes(claims["scope"], claims["scp"])
}

func parseScopeClaim(claimValue interface{}, separator string) []string {
	if separator == "" {
		separator = defaultScopeClaimSeparator
	}
	var scopes []string
	switch v := claimValue.(type) {
	case string:
		for _, s := range strings.Split(v, separator) {
			if s = strings.TrimSpace(s); s != "" {
				scopes = append(scopes, s)
			}
		}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					scopes = append(scopes, s)
				}
			}
		}
	}
	return scopes
}

func buildScopesMap(scopes []string) map[string]bool {
	if len(scopes) == 0 {
		return nil
	}
	result := make(map[string]bool, len(scopes))
	for _, s := range scopes {
		result[s] = true
	}
	return result
}

type ScopeConstraints struct {
	AllOf []string
	AnyOf []string
}

func (s ScopeConstraints) isEmpty() bool { return len(s.AllOf) == 0 && len(s.AnyOf) == 0 }

type ClaimMatcher struct {
	Claim             string
	Values            []string
	legacyExactString bool
}

type ClaimConstraints struct {
	AllOf []ClaimMatcher
	AnyOf []ClaimMatcher
}

func (c ClaimConstraints) isEmpty() bool { return len(c.AllOf) == 0 && len(c.AnyOf) == 0 }

func stringArrayField(m map[string]interface{}, key string) ([]string, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%q must be an array", key)
	}
	var out []string
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%q entries must be strings", key)
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func parseScopeConstraints(params map[string]interface{}) (ScopeConstraints, error) {
	raw, present := params["scopes"]
	if !present || raw == nil {
		return ScopeConstraints{}, nil
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return ScopeConstraints{}, fmt.Errorf("scopes must be an object")
	}
	allOf, err := stringArrayField(m, "allOf")
	if err != nil {
		return ScopeConstraints{}, fmt.Errorf("scopes.%w", err)
	}
	anyOf, err := stringArrayField(m, "anyOf")
	if err != nil {
		return ScopeConstraints{}, fmt.Errorf("scopes.%w", err)
	}
	return ScopeConstraints{AllOf: allOf, AnyOf: anyOf}, nil
}

func parseClaimMatchers(raw interface{}, field string) ([]ClaimMatcher, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an array", field)
	}
	var out []ClaimMatcher
	for _, item := range arr {
		mm, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("%s entries must be objects", field)
		}
		claim := strings.TrimSpace(getString(mm["claim"]))
		if claim == "" {
			return nil, fmt.Errorf("%s entries must have a non-empty 'claim'", field)
		}
		values, err := stringArrayField(mm, "values")
		if err != nil {
			return nil, fmt.Errorf("%s claim %q %w", field, claim, err)
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("%s claim %q must have at least one value", field, claim)
		}
		out = append(out, ClaimMatcher{Claim: claim, Values: values})
	}
	return out, nil
}

func parseClaimConstraints(params map[string]interface{}) (ClaimConstraints, error) {
	raw, present := params["claims"]
	if !present || raw == nil {
		return ClaimConstraints{}, nil
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return ClaimConstraints{}, fmt.Errorf("claims must be an object")
	}
	allOf, err := parseClaimMatchers(m["allOf"], "claims.allOf")
	if err != nil {
		return ClaimConstraints{}, err
	}
	anyOf, err := parseClaimMatchers(m["anyOf"], "claims.anyOf")
	if err != nil {
		return ClaimConstraints{}, err
	}
	return ClaimConstraints{AllOf: allOf, AnyOf: anyOf}, nil
}

func scopeConstraintsFromRequiredScopes(rs []string) ScopeConstraints {
	return ScopeConstraints{AnyOf: rs}
}

func claimConstraintsFromRequiredClaims(rc map[string]string) ClaimConstraints {
	matchers := make([]ClaimMatcher, 0, len(rc))
	for claim, value := range rc {
		matchers = append(matchers, ClaimMatcher{Claim: claim, Values: []string{value}, legacyExactString: true})
	}
	return ClaimConstraints{AllOf: matchers}
}

func resolveScopeConstraints(params map[string]interface{}) (ScopeConstraints, error) {
	sc, err := parseScopeConstraints(params)
	if err != nil {
		return ScopeConstraints{}, err
	}
	if !sc.isEmpty() {
		return sc, nil
	}
	if old := getStringArrayParam(params, "requiredScopes", nil); len(old) > 0 {
		return scopeConstraintsFromRequiredScopes(old), nil
	}
	return ScopeConstraints{}, nil
}

func resolveClaimConstraints(params map[string]interface{}) (ClaimConstraints, error) {
	cc, err := parseClaimConstraints(params)
	if err != nil {
		return ClaimConstraints{}, err
	}
	if !cc.isEmpty() {
		return cc, nil
	}
	if old := getStringMapParam(params, "requiredClaims", nil); len(old) > 0 {
		return claimConstraintsFromRequiredClaims(old), nil
	}
	return ClaimConstraints{}, nil
}

func claimValuesAsStrings(v interface{}) []string {
	switch val := v.(type) {
	case nil:
		return nil
	case []interface{}:
		var out []string
		for _, item := range val {
			if s := claimValueToString(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		if s := claimValueToString(v); s != "" {
			return []string{s}
		}
		return nil
	}
}

func claimMatcherMatches(m ClaimMatcher, claims jwt.MapClaims) bool {
	if len(m.Values) == 0 {
		return false
	}
	want := make(map[string]bool, len(m.Values))
	for _, v := range m.Values {
		want[v] = true
	}
	if m.legacyExactString {
		got := getString(claims[m.Claim])
		return got != "" && want[got]
	}
	tokenVals := claimValuesAsStrings(claims[m.Claim])
	for _, tv := range tokenVals {
		if want[tv] {
			return true
		}
	}
	return false
}

func evaluateScopeConstraints(sc ScopeConstraints, tokenScopes map[string]bool) (bool, string) {
	for _, s := range sc.AllOf {
		if !tokenScopes[s] {
			return false, fmt.Sprintf("required scope %q not present", s)
		}
	}
	if len(sc.AnyOf) > 0 {
		found := false
		for _, s := range sc.AnyOf {
			if tokenScopes[s] {
				found = true
				break
			}
		}
		if !found {
			return false, fmt.Sprintf("none of the any-of scopes %v present", sc.AnyOf)
		}
	}
	return true, ""
}

func evaluateClaimConstraints(cc ClaimConstraints, claims jwt.MapClaims) (bool, string) {
	for _, m := range cc.AllOf {
		if !claimMatcherMatches(m, claims) {
			return false, fmt.Sprintf("required claim %q not satisfied", m.Claim)
		}
	}
	if len(cc.AnyOf) > 0 {
		found := false
		for _, m := range cc.AnyOf {
			if claimMatcherMatches(m, claims) {
				found = true
				break
			}
		}
		if !found {
			return false, "none of the any-of claim matchers satisfied"
		}
	}
	return true, ""
}

func logDeprecatedParamUsage(params map[string]interface{}) {
	if len(getStringArrayParam(params, "requiredScopes", nil)) > 0 {
		if sc, err := parseScopeConstraints(params); err == nil && !sc.isEmpty() {
			slog.Warn("JWT Auth Policy: 'requiredScopes' is deprecated and ignored because 'scopes' is configured; remove 'requiredScopes' and use 'scopes' (allOf/anyOf).")
		} else {
			slog.Warn("JWT Auth Policy: 'requiredScopes' is deprecated; migrate to 'scopes' (allOf/anyOf).")
		}
	}
	if len(getStringMapParam(params, "requiredClaims", nil)) > 0 {
		if cc, err := parseClaimConstraints(params); err == nil && !cc.isEmpty() {
			slog.Warn("JWT Auth Policy: 'requiredClaims' is deprecated and ignored because 'claims' is configured; remove 'requiredClaims' and use 'claims' (allOf/anyOf).")
		} else {
			slog.Warn("JWT Auth Policy: 'requiredClaims' is deprecated; migrate to 'claims' (allOf/anyOf).")
		}
	}
}

func buildProperties(claims jwt.MapClaims) map[string]string {
	var props map[string]string
	for k, v := range claims {
		if standardJWTClaims[k] {
			continue
		}
		if props == nil {
			props = make(map[string]string)
		}
		props[k] = claimValueToString(v)
	}
	return props
}

func buildTypedProperties(claims jwt.MapClaims) map[string]interface{} {
	var out map[string]interface{}
	for k, v := range claims {
		if standardJWTClaims[k] {
			continue
		}
		if v == nil {
			continue
		}
		if out == nil {
			out = make(map[string]interface{})
		}
		out[k] = v
	}
	return out
}

func getString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func getBool(v interface{}) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func getBoolParam(params map[string]interface{}, key string, defaultValue bool) bool {
	if v, ok := params[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return defaultValue
}

func getStringParam(params map[string]interface{}, key, defaultValue string) string {
	if v, ok := params[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return defaultValue
}

func getIntParam(params map[string]interface{}, key string, defaultValue int) int {
	if v, ok := params[key]; ok {
		if i, ok := v.(int); ok {
			return i
		}
		if f, ok := v.(float64); ok {
			return int(f)
		}
	}
	return defaultValue
}

func getStringArrayParam(params map[string]interface{}, key string, defaultValue []string) []string {
	if v, ok := params[key]; ok {
		if arr, ok := v.([]interface{}); ok {
			var result []string
			for _, item := range arr {
				if s, ok := item.(string); ok {
					result = append(result, s)
				}
			}
			if len(result) > 0 {
				return result
			}
		}
	}
	return defaultValue
}

func getStringMapParam(params map[string]interface{}, key string, defaultValue map[string]string) map[string]string {
	if v, ok := params[key]; ok {
		if m, ok := v.(map[string]interface{}); ok {
			result := make(map[string]string)
			for k, val := range m {
				if s, ok := val.(string); ok {
					result[k] = s
				}
			}
			if len(result) > 0 {
				return result
			}
		}
	}
	return defaultValue
}

func claimValueToString(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case float64:
		return fmt.Sprintf("%v", int64(val))
	case bool:
		return fmt.Sprintf("%v", val)
	default:
		bytes, _ := json.Marshal(val)
		return string(bytes)
	}
}

func loadTLSConfig(certPath string) (*tls.Config, error) {
	certData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(certData) {
		return nil, fmt.Errorf("failed to parse PEM certificate from %s", certPath)
	}
	return &tls.Config{
		RootCAs:    caCertPool,
		MinVersion: tls.VersionTLS12,
	}, nil
}

func loadPublicKeyFromCertificate(certPath string) (crypto.PublicKey, error) {
	certData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}
	return parsePublicKeyFromString(string(certData))
}

func parsePublicKeyFromString(pemData string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from certificate data")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err == nil {
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			return pub, nil
		case *ecdsa.PublicKey:
			return pub, nil
		}
		return nil, fmt.Errorf("certificate does not contain a supported public key (RSA or ECDSA)")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key from certificate data: %w", err)
	}

	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		return pub, nil
	case *ecdsa.PublicKey:
		return pub, nil
	}

	return nil, fmt.Errorf("certificate data does not contain a supported public key (RSA or ECDSA)")
}

func (p *JwtAuthPolicy) OnRequestHeaders(ctx context.Context, reqCtx *RequestHeaderContext, params map[string]interface{}) RequestHeaderAction {
	headerName := getStringParam(params, "headerName", "Authorization")
	authHeaderScheme := getStringParam(params, "authHeaderScheme", "Bearer")
	onFailureStatusCode := getIntParam(params, "onFailureStatusCode", 401)
	errorMessageFormat := getStringParam(params, "errorMessageFormat", "json")
	errorMessage := getStringParam(params, "errorMessage", "Authentication failed")
	leewayStr := getStringParam(params, "leeway", "30s")
	jwksCacheTtlStr := getStringParam(params, "jwksCacheTtl", "5m")
	jwksFetchTimeoutStr := getStringParam(params, "jwksFetchTimeout", "5s")
	jwksFetchRetryCount := getIntParam(params, "jwksFetchRetryCount", 3)
	jwksFetchRetryIntervalStr := getStringParam(params, "jwksFetchRetryInterval", "2s")
	validateIssuer := getBoolParam(params, "validateIssuer", true)
	tokenCaching := getBoolParam(params, "tokenCaching", true)
	tokenCacheTtlStr := getStringParam(params, "tokenCacheTtl", "5m")
	negativeCacheTtlStr := getStringParam(params, "negativeCacheTtl", "30s")

	leeway, err := time.ParseDuration(leewayStr)
	if err != nil {
		leeway = 30 * time.Second
	}
	jwksCacheTtl, err := time.ParseDuration(jwksCacheTtlStr)
	if err != nil {
		jwksCacheTtl = 5 * time.Minute
	}
	jwksFetchTimeout, err := time.ParseDuration(jwksFetchTimeoutStr)
	if err != nil {
		jwksFetchTimeout = 5 * time.Second
	}
	jwksFetchRetryInterval, err := time.ParseDuration(jwksFetchRetryIntervalStr)
	if err != nil {
		jwksFetchRetryInterval = 2 * time.Second
	}
	tokenCacheTtl, err := time.ParseDuration(tokenCacheTtlStr)
	if err != nil {
		tokenCacheTtl = defaultTokenCacheTtl
	}
	negativeCacheTtl, err := time.ParseDuration(negativeCacheTtlStr)
	if err != nil {
		negativeCacheTtl = defaultNegativeCacheTtl
	}

	keyManagersRaw, ok := params["keyManagers"]
	if !ok {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "key managers not configured")
	}

	userIssuers := getStringArrayParam(params, "issuers", []string{})
	userAudiences := getStringArrayParam(params, "audiences", []string{})

	scopeConstraints, scopeErr := resolveScopeConstraints(params)
	if scopeErr != nil {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "invalid scopes configuration")
	}
	claimConstraints, claimErr := resolveClaimConstraints(params)
	if claimErr != nil {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "invalid claims configuration")
	}
	userClaimMappings := getStringMapParam(params, "claimMappings", map[string]string{})
	userIdClaim := getStringParam(params, "userIdClaim", "sub")
	userAuthHeaderPrefix := getStringParam(params, "authHeaderPrefix", "")
	forwardToken := getBoolParam(params, "forwardToken", true)
	forwardedTokenHeader := getStringParam(params, "forwardedTokenHeader", "x-forwarded-authorization")
	forwardTokenStripScheme := getBoolParam(params, "forwardTokenStripScheme", false)

	if userAuthHeaderPrefix != "" {
		authHeaderScheme = userAuthHeaderPrefix
	}

	authHeaders := reqCtx.DownstreamHeaders().Get(strings.ToLower(headerName))
	if len(authHeaders) == 0 {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "missing authorization header")
	}

	authHeader := authHeaders[0]
	token := extractToken(authHeader, authHeaderScheme)
	if token == "" {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "invalid authorization header format")
	}

	var cacheKey string
	if tokenCaching {
		fingerprint := tokenConfigFingerprint(reqCtx.APIId, reqCtx.APIName, keyManagersRaw, validateIssuer, userIssuers, leeway)
		cacheKey = buildTokenCacheKey(fingerprint, token)
		if verdict, hit := p.getCachedVerdict(ctx, cacheKey); hit {
			if verdict.ok {
				return p.finishAuthentication(reqCtx, verdict.claims, verdict.scopes, onFailureStatusCode, errorMessageFormat, errorMessage,
					userAudiences, scopeConstraints, claimConstraints, userClaimMappings, userIdClaim,
					headerName, authHeader, token, forwardToken, forwardedTokenHeader, forwardTokenStripScheme)
			}
			return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, verdict.reason)
		}
	}

	keyManagers := make(map[string]*KeyManager)
	keyManagersList, ok := keyManagersRaw.([]interface{})
	if ok {
		for _, km := range keyManagersList {
			if kmMap, ok := km.(map[string]interface{}); ok {
				name := getString(kmMap["name"])
				issuer := getString(kmMap["issuer"])
				if name == "" {
					continue
				}

				scopeClaim := getString(kmMap["scopeClaim"])
				scopeClaimSeparator := getString(kmMap["scopeClaimSeparator"])
				if scopeClaim != "" && scopeClaimSeparator == "" {
					scopeClaimSeparator = defaultScopeClaimSeparator
				}

				keyManager := &KeyManager{
					Name:                name,
					Issuer:              issuer,
					ScopeClaim:          scopeClaim,
					ScopeClaimSeparator: scopeClaimSeparator,
				}
				if jwksRaw, ok := kmMap["jwks"].(map[string]interface{}); ok {
					jwksConfig := &JWKSConfig{}
					if remoteRaw, ok := jwksRaw["remote"].(map[string]interface{}); ok {
						uri := getString(remoteRaw["uri"])
						certPath := getString(remoteRaw["certificatePath"])
						skipTlsVerify := getBool(remoteRaw["skipTlsVerify"])
						if uri != "" {
							remoteJWKS := &RemoteJWKS{URI: uri, CertificatePath: certPath, SkipTlsVerify: skipTlsVerify}
							if certPath != "" {
								tlsConfig, err := loadTLSConfig(certPath)
								if err != nil {
									continue
								}
								remoteJWKS.tlsConfig = tlsConfig
							} else if skipTlsVerify {
								remoteJWKS.tlsConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
							}
							jwksConfig.Remote = remoteJWKS
						}
					}
					if localRaw, ok := jwksRaw["local"].(map[string]interface{}); ok {
						inline := getString(localRaw["inline"])
						certPath := getString(localRaw["certificatePath"])

						if inline != "" || certPath != "" {
							localCert := &LocalCert{Inline: inline, CertificatePath: certPath}
							var publicKey crypto.PublicKey
							var certErr error
							if inline != "" {
								publicKey, certErr = parsePublicKeyFromString(inline)
							} else if certPath != "" {
								publicKey, certErr = loadPublicKeyFromCertificate(certPath)
							}
							if certErr != nil {
								continue
							}
							localCert.PublicKey = publicKey
							jwksConfig.Local = localCert
						}
					}
					if jwksConfig.Remote != nil || jwksConfig.Local != nil {
						keyManager.JWKS = jwksConfig
						keyManagers[name] = keyManager
					}
				}
			}
		}
	}

	if len(keyManagers) == 0 {
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "no key managers configured")
	}

	unverifiedToken, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		if tokenCaching {
			p.putVerdict(ctx, cacheKey, cachedVerdict{ok: false, reason: "invalid token format", expiresAt: time.Now().Add(negativeCacheTtl)})
		}
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "invalid token format")
	}

	claims, matchedKeyManager, err := p.validateTokenWithSignature(token, unverifiedToken, keyManagers, userIssuers, validateIssuer,
		leeway, jwksCacheTtl, jwksFetchTimeout, jwksFetchRetryCount, jwksFetchRetryInterval)
	if err != nil {
		failureReason := fmt.Sprintf("token validation failed: %v", err)
		if tokenCaching && errors.Is(err, errTokenExpired) {
			p.putVerdict(ctx, cacheKey, cachedVerdict{ok: false, reason: failureReason, expiresAt: time.Now().Add(negativeCacheTtl)})
		}
		return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, failureReason)
	}

	scopes := resolveScopes(claims, matchedKeyManager)

	if tokenCaching {
		expiresAt := time.Now().Add(tokenCacheTtl)
		if expFloat, ok := claims["exp"].(float64); ok {
			tokenExpiry := time.Unix(int64(expFloat), 0).Add(-leeway)
			if tokenExpiry.Before(expiresAt) {
				expiresAt = tokenExpiry
			}
		}
		if expiresAt.After(time.Now()) {
			p.putVerdict(ctx, cacheKey, cachedVerdict{ok: true, claims: claims, scopes: scopes, expiresAt: expiresAt})
		}
	}

	return p.finishAuthentication(reqCtx, claims, scopes, onFailureStatusCode, errorMessageFormat, errorMessage,
		userAudiences, scopeConstraints, claimConstraints, userClaimMappings, userIdClaim,
		headerName, authHeader, token, forwardToken, forwardedTokenHeader, forwardTokenStripScheme)
}

func (p *JwtAuthPolicy) finishAuthentication(reqCtx *RequestHeaderContext, claims jwt.MapClaims, scopes []string,
	onFailureStatusCode int, errorMessageFormat, errorMessage string,
	userAudiences []string, scopeConstraints ScopeConstraints, claimConstraints ClaimConstraints, userClaimMappings map[string]string,
	userIdClaim, headerName, authHeader, token string,
	forwardToken bool, forwardedTokenHeader string, forwardTokenStripScheme bool) RequestHeaderAction {

	if len(userAudiences) > 0 {
		aud := parseAudience(claims["aud"])
		found := false
		for _, userAud := range userAudiences {
			for _, tokenAud := range aud {
				if tokenAud == userAud {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "no valid audience found in token")
		}
	}

	if !scopeConstraints.isEmpty() {
		if ok, _ := evaluateScopeConstraints(scopeConstraints, buildScopesMap(scopes)); !ok {
			return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "required scopes not satisfied")
		}
	}

	if !claimConstraints.isEmpty() {
		if ok, _ := evaluateClaimConstraints(claimConstraints, claims); !ok {
			return p.handleAuthFailureHeaders(reqCtx.SharedContext, onFailureStatusCode, errorMessageFormat, errorMessage, "required claims not satisfied")
		}
	}

	return p.handleAuthSuccessHeaders(reqCtx.SharedContext, claims, scopes, userClaimMappings, userIdClaim, headerName, authHeader, token,
		forwardToken, forwardedTokenHeader, forwardTokenStripScheme)
}

func (p *JwtAuthPolicy) handleAuthSuccessHeaders(shared *SharedContext, claims jwt.MapClaims, scopes []string, claimMappings map[string]string,
	userIdClaim string, headerName string, authHeaderValue string, tokenValue string, forwardToken bool, forwardedTokenHeader string,
	forwardTokenStripScheme bool) RequestHeaderAction {
	sub, _ := claims["sub"].(string)
	iss, _ := claims["iss"].(string)
	jti, _ := claims["jti"].(string)
	credential_id, _ := claims["client_id"].(string)

	subject := sub
	if userIdClaim != "" && userIdClaim != "sub" {
		if v, ok := claims[userIdClaim]; ok {
			candidate := strings.TrimSpace(claimValueToString(v))
			if candidate != "" && candidate != "null" {
				subject = candidate
			}
		}
	}

	shared.AuthContext = &AuthContext{
		Authenticated:   true,
		AuthType:        AuthType,
		Subject:         subject,
		Issuer:          iss,
		Audience:        parseAudience(claims["aud"]),
		Scopes:          buildScopesMap(scopes),
		Properties:      buildProperties(claims),
		TypedProperties: buildTypedProperties(claims),
		TokenId:         jti,
		CredentialID:    credential_id,
		Previous:        shared.AuthContext,
	}

	modifications := UpstreamRequestHeaderModifications{
		HeadersToSet: make(map[string]string),
	}

	canonicalIn := http.CanonicalHeaderKey(headerName)
	canonicalOut := http.CanonicalHeaderKey(forwardedTokenHeader)

	if !forwardToken {
		modifications.HeadersToRemove = []string{canonicalIn}
	} else {
		forwardValue := authHeaderValue
		if forwardTokenStripScheme {
			forwardValue = tokenValue
		}
		if canonicalOut != canonicalIn {
			modifications.HeadersToSet[canonicalOut] = forwardValue
			modifications.HeadersToRemove = []string{canonicalIn}
		} else if forwardTokenStripScheme {
			modifications.HeadersToSet[canonicalOut] = forwardValue
		}
	}

	type mappedHeader struct {
		name  string
		value string
	}
	mappedHeaders := make(map[string]mappedHeader, len(claimMappings))
	for claimName, configuredHeaderName := range claimMappings {
		canonicalHeaderName := http.CanonicalHeaderKey(configuredHeaderName)
		if forwardToken && canonicalHeaderName == canonicalOut {
			continue
		}

		header, initialized := mappedHeaders[canonicalHeaderName]
		if !initialized {
			header.name = configuredHeaderName
		}
		if claimValue, ok := claims[claimName]; ok {
			header.value = claimValueToString(claimValue)
		}
		mappedHeaders[canonicalHeaderName] = header
	}

	for _, header := range mappedHeaders {
		modifications.HeadersToSet[header.name] = header.value
	}

	return modifications
}

func (p *JwtAuthPolicy) handleAuthFailureHeaders(shared *SharedContext, statusCode int, errorFormat, errorMessage, reason string) RequestHeaderAction {
	shared.AuthContext = &AuthContext{
		Authenticated: false,
		AuthType:      AuthType,
		Previous:      shared.AuthContext,
	}

	headers := map[string]string{
		"content-type": "application/json",
	}

	var body string
	switch errorFormat {
	case "plain":
		body = errorMessage
		headers["content-type"] = "text/plain"
	case "minimal":
		body = "Unauthorized"
	default:
		errResponse := map[string]interface{}{
			"error":   "Unauthorized",
			"message": errorMessage,
		}
		bodyBytes, _ := json.Marshal(errResponse)
		body = string(bodyBytes)
	}

	return ImmediateResponse{
		StatusCode: statusCode,
		Headers:    headers,
		Body:       []byte(body),
	}
}