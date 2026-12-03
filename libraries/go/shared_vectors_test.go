//go:build go1.25

package standardwebhooks_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

type sharedVerifierConfig struct {
	Secret     string   `json:"secret"`
	EndpointID string   `json:"endpoint_id"`
	PublicKeys []string `json:"public_keys"`
}

type sharedVerifier interface {
	Verify([]byte, http.Header) error
	EndpointVerificationResponse(string) string
}

type sharedSignatureVector struct {
	ID       string               `json:"id"`
	Scheme   string               `json:"scheme"`
	Verifier sharedVerifierConfig `json:"verifier"`
	Body     string               `json:"body"`
	Headers  map[string]string    `json:"headers"`
	Expect   string               `json:"expect"`
}

type sharedChallengeVector struct {
	ID        string               `json:"id"`
	Scheme    string               `json:"scheme"`
	Verifier  sharedVerifierConfig `json:"verifier"`
	Challenge string               `json:"challenge"`
	Response  string               `json:"response"`
}

type sharedVectors struct {
	SchemaVersion int                     `json:"schema_version"`
	Now           int64                   `json:"now"`
	Cases         []sharedSignatureVector `json:"cases"`
	Challenges    []sharedChallengeVector `json:"challenges"`
}

func loadSharedVectors(t *testing.T) sharedVectors {
	t.Helper()
	data, err := os.ReadFile("../../spec/test-vectors/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors sharedVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.SchemaVersion != 1 || len(vectors.Cases) == 0 || len(vectors.Challenges) == 0 {
		t.Fatal("invalid or empty shared test vectors")
	}
	return vectors
}

func newSharedVerifier(t *testing.T, scheme string, config sharedVerifierConfig) sharedVerifier {
	t.Helper()
	var verifier sharedVerifier
	var err error
	switch scheme {
	case "v1":
		verifier, err = standardwebhooks.NewWebhook(config.Secret)
	case "v2a":
		verifier, err = standardwebhooks.NewWebhookAsymmetric(config.EndpointID, config.PublicKeys)
	default:
		t.Fatalf("unknown signature scheme: %q", scheme)
	}
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func TestSharedSignatures(t *testing.T) {
	// Go 1.21 modules retain legacy timer semantics on Go 1.25, but
	// synctest requires synchronous timers. Scope the override to this test.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",asynctimerchan=0")
	vectors := loadSharedVectors(t)
	for _, vector := range vectors.Cases {
		t.Run(vector.ID, func(t *testing.T) {
			verifier := newSharedVerifier(t, vector.Scheme, vector.Verifier)
			headers := make(http.Header)
			for name, value := range vector.Headers {
				headers.Set(name, value)
			}
			if vector.Expect != "accept" && vector.Expect != "reject" {
				t.Fatalf("unknown expected outcome: %q", vector.Expect)
			}
			synctest.Test(t, func(t *testing.T) {
				// Advance only the bubble's virtual clock, without waiting in real time.
				advance := time.Unix(vectors.Now, 0).Sub(time.Now())
				if advance < 0 {
					t.Fatal("fixture clock precedes the synctest clock")
				}
				time.Sleep(advance)
				err := verifier.Verify([]byte(vector.Body), headers)
				if vector.Expect == "accept" && err != nil {
					t.Fatalf("expected acceptance, got %v", err)
				}
				if vector.Expect == "reject" && err == nil {
					t.Fatal("expected verification error")
				}
				if err != nil &&
					!errors.Is(err, standardwebhooks.ErrRequiredHeaders) &&
					!errors.Is(err, standardwebhooks.ErrInvalidHeaders) &&
					!errors.Is(err, standardwebhooks.ErrNoMatchingSignature) &&
					!errors.Is(err, standardwebhooks.ErrMessageTooOld) &&
					!errors.Is(err, standardwebhooks.ErrMessageTooNew) {
					t.Fatalf("unexpected verification error: %v", err)
				}
			})
		})
	}
}

func TestSharedChallenges(t *testing.T) {
	vectors := loadSharedVectors(t)
	for _, vector := range vectors.Challenges {
		t.Run(vector.ID, func(t *testing.T) {
			verifier := newSharedVerifier(t, vector.Scheme, vector.Verifier)
			if got := verifier.EndpointVerificationResponse(vector.Challenge); got != vector.Response {
				t.Fatalf("challenge response %q, want %q", got, vector.Response)
			}
		})
	}
}
