package standardwebhooks

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	mldsaContext              string = "standard-webhooks/v3h"
	mldsaSignaturePrefix      string = "v3h,"
	mldsaPublicKeyPrefix      string = "whpqpk_"
	mldsaSecretSeedPrefix     string = "whpqsk_"
	mldsaPublicKeySize               = 1952
	mldsaSeedSize                    = 32
	mldsaSignatureSize               = 3309
	mldsaSignatureBase64Chars        = 4412
)

type mldsaVerifierBackend interface {
	verify(content []byte, signature []byte) bool
}

type mldsaSignerBackend interface {
	sign(content []byte) ([]byte, error)
	publicKey() []byte
}

// WebhookMlDsa verifies experimental pure ML-DSA-65 (`v3h`) signatures.
//
// The scheme is not accepted and is not for production use. The signed
// content is `endpoint_id.msg_id.timestamp.payload` with the fixed context
// `standard-webhooks/v3h`.
type WebhookMlDsa struct {
	endpointID string
	backend    mldsaVerifierBackend
}

// NewWebhookMlDsa creates a verifier for experimental pure ML-DSA-65 (`v3h`)
// signatures.
//
// publicKeys contains trusted public keys formatted as `whpqpk_` followed by
// the base64 encoded 1952 byte ML-DSA-65 public key. A webhook is accepted if
// it was signed by any of them.
func NewWebhookMlDsa(endpointID string, publicKeys []string) (*WebhookMlDsa, error) {
	if len(publicKeys) == 0 {
		return nil, ErrNoPublicKeys
	}
	if err := validateEndpointID(endpointID); err != nil {
		return nil, err
	}

	keys := make([][]byte, 0, len(publicKeys))
	for _, publicKey := range publicKeys {
		encoded, ok := strings.CutPrefix(strings.TrimSpace(publicKey), mldsaPublicKeyPrefix)
		if !ok {
			return nil, fmt.Errorf("unable to create webhook, err: %w", ErrInvalidPublicKey)
		}
		key, err := decodeStrictBase64(encoded)
		if err != nil {
			return nil, fmt.Errorf("unable to create webhook, err: %w", errors.Join(err, ErrInvalidPublicKey))
		}
		if len(key) != mldsaPublicKeySize {
			return nil, fmt.Errorf("unable to create webhook, err: %w", ErrInvalidPublicKey)
		}
		keys = append(keys, key)
	}

	backend, err := newMlDsaVerifier(keys)
	if err != nil {
		return nil, err
	}

	return &WebhookMlDsa{
		endpointID: endpointID,
		backend:    backend,
	}, nil
}

// Verify validates the payload against the webhook signature headers using
// the trusted public keys and the endpoint ID.
func (wh *WebhookMlDsa) Verify(payload []byte, headers http.Header) error {
	return wh.verify(payload, headers, true)
}

// VerifyIgnoringTimestamp validates the payload against the webhook signature
// headers without checking the timestamp tolerance.
//
// WARNING: This function does not check the signature's timestamp.
// We recommend using the `Verify` function instead.
func (wh *WebhookMlDsa) VerifyIgnoringTimestamp(payload []byte, headers http.Header) error {
	return wh.verify(payload, headers, false)
}

func (wh *WebhookMlDsa) verify(payload []byte, headers http.Header, enforceTolerance bool) error {
	msgId, msgSignature, timestamp, err := parseVerifyHeaders(headers, enforceTolerance)
	if err != nil {
		return err
	}

	tokens, err := signatureTokens(msgSignature)
	if err != nil {
		return fmt.Errorf("unable to verify payload, err: %w", err)
	}

	content, err := signedContentBytes(wh.endpointID, msgId, timestamp, payload)
	if err != nil {
		return err
	}

	if wh.backend == nil {
		return fmt.Errorf("unable to verify payload, err: %w", ErrMlDsaUnsupported)
	}

	candidates := 0
	for _, token := range tokens {
		if !strings.HasPrefix(token, mldsaSignaturePrefix) {
			continue
		}
		if candidates >= maxSignatureCandidates {
			break
		}
		candidates++
		body := strings.TrimPrefix(token, mldsaSignaturePrefix)
		if len(body) != mldsaSignatureBase64Chars {
			continue
		}
		signature, err := decodeStrictBase64(body)
		if err != nil || len(signature) != mldsaSignatureSize {
			continue
		}
		if wh.backend.verify(content, signature) {
			return nil
		}
	}

	return fmt.Errorf("unable to verify payload, err: %w", ErrNoMatchingSignature)
}

// WebhookMlDsaSigner signs webhooks with experimental pure ML-DSA-65 (`v3h`)
// signatures.
type WebhookMlDsaSigner struct {
	backend mldsaSignerBackend
}

// NewWebhookMlDsaSigner creates a signer for experimental pure ML-DSA-65
// (`v3h`) signatures.
//
// secretSeed is formatted as `whpqsk_` followed by the base64 encoded 32 byte
// ML-DSA-65 seed.
func NewWebhookMlDsaSigner(secretSeed string) (*WebhookMlDsaSigner, error) {
	encoded, ok := strings.CutPrefix(strings.TrimSpace(secretSeed), mldsaSecretSeedPrefix)
	if !ok {
		return nil, fmt.Errorf("unable to create signer, err: %w", ErrInvalidSecretKey)
	}
	seed, err := decodeStrictBase64(encoded)
	if err != nil {
		return nil, fmt.Errorf("unable to create signer, err: %w", errors.Join(err, ErrInvalidSecretKey))
	}
	if len(seed) != mldsaSeedSize {
		return nil, fmt.Errorf("unable to create signer, err: %w", ErrInvalidSecretKey)
	}

	backend, err := newMlDsaSigner(seed)
	if err != nil {
		return nil, err
	}

	return &WebhookMlDsaSigner{backend: backend}, nil
}

// Sign calculates the `v3h` signature of a webhook sent to the endpoint with
// the given endpoint ID, and returns it formatted for the `webhook-signature`
// header (`v3h,<base64 signature>`).
func (s *WebhookMlDsaSigner) Sign(endpointID, msgID string, timestamp time.Time, payload []byte) (string, error) {
	content, err := signedContentBytes(endpointID, msgID, timestamp, payload)
	if err != nil {
		return "", err
	}
	if s.backend == nil {
		return "", fmt.Errorf("unable to sign payload, err: %w", ErrMlDsaUnsupported)
	}
	signature, err := s.backend.sign(content)
	if err != nil {
		return "", fmt.Errorf("unable to sign payload, err: %w", err)
	}
	return mldsaSignaturePrefix + base64enc.EncodeToString(signature), nil
}

// PublicKey returns the public key matching the secret seed, formatted as
// `whpqpk_` followed by the base64 encoded ML-DSA-65 public key.
func (s *WebhookMlDsaSigner) PublicKey() string {
	if s.backend == nil {
		return ""
	}
	return mldsaPublicKeyPrefix + base64enc.EncodeToString(s.backend.publicKey())
}
