//go:build !go1.27

package standardwebhooks_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

type legacyMlDsaFixture struct {
	Keys map[string]struct {
		Seed      string `json:"seed"`
		PublicKey string `json:"publicKey"`
	} `json:"keys"`
	Vectors []struct {
		Name       string `json:"name"`
		EndpointID string `json:"endpointId"`
		MsgID      string `json:"msgId"`
		Payload    string `json:"payload"`
		Signature  string `json:"signature"`
	} `json:"vectors"`
}

type legacyMlDsaVector struct {
	publicKey  string
	secretSeed string
	endpointID string
	msgID      string
	payload    []byte
	signature  string
}

func loadLegacyMlDsaVector(t *testing.T) legacyMlDsaVector {
	t.Helper()
	data, err := os.ReadFile("testdata/mldsa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture legacyMlDsaFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	key, ok := fixture.Keys["primary"]
	if !ok {
		t.Fatal("missing primary fixture key")
	}
	for _, v := range fixture.Vectors {
		if v.Name != "json" {
			continue
		}
		return legacyMlDsaVector{
			publicKey:  "whpqpk_" + key.PublicKey,
			secretSeed: "whpqsk_" + key.Seed,
			endpointID: v.EndpointID,
			msgID:      v.MsgID,
			payload:    []byte(v.Payload),
			signature:  "v3h," + v.Signature,
		}
	}
	t.Fatal("missing json fixture vector")
	return legacyMlDsaVector{}
}

func TestWebhookMlDsaLegacyVerifierUnsupported(t *testing.T) {
	vector := loadLegacyMlDsaVector(t)
	header := http.Header{}
	header.Set(standardwebhooks.HeaderWebhookID, vector.msgID)
	header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(time.Now().Unix()))
	header.Set(standardwebhooks.HeaderWebhookSignature, vector.signature)

	wh, err := standardwebhooks.NewWebhookMlDsa(vector.endpointID, []string{vector.publicKey})
	if err != nil {
		if !errors.Is(err, standardwebhooks.ErrMlDsaUnsupported) {
			t.Fatalf("expected %s, got %v", standardwebhooks.ErrMlDsaUnsupported, err)
		}
		if wh != nil {
			t.Fatal("expected a nil verifier with an error")
		}
		return
	}
	if wh == nil {
		t.Fatal("expected a verifier when the constructor returns no error")
	}
	if err := wh.VerifyIgnoringTimestamp(vector.payload, header); !errors.Is(err, standardwebhooks.ErrMlDsaUnsupported) {
		t.Fatalf("VerifyIgnoringTimestamp: expected %s, got %v", standardwebhooks.ErrMlDsaUnsupported, err)
	}
	if err := wh.Verify(vector.payload, header); !errors.Is(err, standardwebhooks.ErrMlDsaUnsupported) {
		t.Fatalf("Verify: expected %s, got %v", standardwebhooks.ErrMlDsaUnsupported, err)
	}
}

func TestWebhookMlDsaLegacySignerUnsupported(t *testing.T) {
	vector := loadLegacyMlDsaVector(t)

	signer, err := standardwebhooks.NewWebhookMlDsaSigner(vector.secretSeed)
	if err != nil {
		if !errors.Is(err, standardwebhooks.ErrMlDsaUnsupported) {
			t.Fatalf("expected %s, got %v", standardwebhooks.ErrMlDsaUnsupported, err)
		}
		if signer != nil {
			t.Fatal("expected a nil signer with an error")
		}
		return
	}
	if signer == nil {
		t.Fatal("expected a signer when the constructor returns no error")
	}
	if _, err := signer.Sign(vector.endpointID, vector.msgID, time.Now(), vector.payload); !errors.Is(err, standardwebhooks.ErrMlDsaUnsupported) {
		t.Fatalf("Sign: expected %s, got %v", standardwebhooks.ErrMlDsaUnsupported, err)
	}
}
