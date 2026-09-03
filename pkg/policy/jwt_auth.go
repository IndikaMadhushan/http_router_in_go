package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go-gateway/pkg/config"
)

type JWTAuthPolicy struct {
	secret []byte
}

func NewJWTAuthPolicy(secret []byte) *JWTAuthPolicy {
	return &JWTAuthPolicy{
		secret: secret,
	}
}

func (p *JWTAuthPolicy) Evaluate(cfg config.PolicyConfig, r *http.Request) error {
	params := cfg.Params

	headerName := params.HeaderName
	if headerName == "" {
		headerName = "Authorization"
	}

	authPrefix := params.AuthHeaderPrefix
	if authPrefix == "" {
		authPrefix = "Bearer"
	}

	forwardToken := true
	if params.ForwardToken != nil {
		forwardToken = *params.ForwardToken
	}

	forwardedHeader := params.ForwardedTokenHeader
	if forwardedHeader == "" {
		forwardedHeader = "x-forwarded-authorization"
	}

	// 1. Extract Token from configured header
	authHeader := r.Header.Get(headerName)
	if authHeader == "" {
		return fmt.Errorf("missing %s header", headerName)
	}

	tokenStr := authHeader
	if strings.HasPrefix(strings.ToLower(authHeader), strings.ToLower(authPrefix)+" ") {
		tokenStr = strings.TrimSpace(authHeader[len(authPrefix):])
	}

	jwtParts := strings.Split(tokenStr, ".")
	if len(jwtParts) != 3 {
		return errors.New("invalid JWT token structure")
	}

	// 2. Signature Verification
	mac := hmac.New(sha256.New, p.secret)
	mac.Write([]byte(jwtParts[0] + "." + jwtParts[1]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expectedSig), []byte(jwtParts[2])) {
		return errors.New("invalid JWT signature")
	}

	// 3. Decode Payload Claims
	payloadBytes, err := base64.RawURLEncoding.DecodeString(jwtParts[1])
	if err != nil {
		return errors.New("failed to decode JWT payload")
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return errors.New("failed to parse JWT claims JSON")
	}

	// 4. Validate Expiration (exp claim) if present
	if exp, ok := claims["exp"].(float64); ok {
		if time.Now().Unix() > int64(exp) {
			return errors.New("JWT token has expired")
		}
	}

	// 5. Apply Claim-to-Header Mappings
	for claimKey, targetHeader := range params.ClaimMappings {
		if val, exists := claims[claimKey]; exists {
			r.Header.Set(targetHeader, fmt.Sprintf("%v", val))
		}
	}

	// 6. Token Forwarding Transformations
	if !forwardToken {
		r.Header.Del(headerName)
	} else {
		tokenToForward := authHeader
		if params.ForwardTokenStripScheme {
			tokenToForward = tokenStr
		}

		if !strings.EqualFold(headerName, forwardedHeader) {
			r.Header.Del(headerName)
			r.Header.Set(forwardedHeader, tokenToForward)
		} else {
			r.Header.Set(headerName, tokenToForward)
		}
	}

	return nil
}
