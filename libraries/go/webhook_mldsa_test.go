//go:build go1.27

package standardwebhooks_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

const (
	mldsaContext              = "standard-webhooks/v3h"
	mldsaSignaturePrefix      = "v3h,"
	mldsaPublicKeyPrefix      = "whpqpk_"
	mldsaSecretSeedPrefix     = "whpqsk_"
	mldsaPublicKeySize        = 1952
	mldsaSeedSize             = 32
	mldsaSignatureSize        = 3309
	mldsaSignatureBase64Chars = 4412
)

// testdata/mldsa-vectors.json is an unchanged copy of
// libraries/javascript/test/mldsa-vectors.json. The provenance field records
// the generator and the independent implementations that check the vectors.
type mldsaVectorFixture struct {
	Provenance string                     `json:"provenance"`
	Context    string                     `json:"context"`
	Keys       map[string]mldsaKeyFixture `json:"keys"`
	Vectors    []mldsaVector              `json:"vectors"`
}

type mldsaKeyFixture struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"publicKey"`
}

type mldsaVector struct {
	Name                string  `json:"name"`
	Kind                string  `json:"kind"`
	Key                 string  `json:"key"`
	EndpointID          string  `json:"endpointId"`
	MsgID               string  `json:"msgId"`
	Timestamp           int64   `json:"timestamp"`
	Payload             string  `json:"payload"`
	PayloadBase64       string  `json:"payloadBase64"`
	Content             string  `json:"content"`
	ContentBase64       string  `json:"contentBase64"`
	Context             string  `json:"context"`
	ContextScope        string  `json:"contextScope"`
	Signature           string  `json:"signature"`
	SignedContent       *string `json:"signedContent"`
	SignedContentBase64 *string `json:"signedContentBase64"`
	SignedContext       *string `json:"signedContext"`
}

func TestWebhookMlDsaFixtureMatchesJavascriptCopy(t *testing.T) {
	goFixture, err := os.ReadFile("testdata/mldsa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	jsFixture, err := os.ReadFile("../javascript/test/mldsa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(goFixture, jsFixture) {
		t.Fatal("Go testdata/mldsa-vectors.json differs from libraries/javascript/test/mldsa-vectors.json")
	}
}

func loadMldsaFixture(t *testing.T) *mldsaVectorFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/mldsa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture mldsaVectorFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Provenance == "" {
		t.Fatal("fixture provenance is empty")
	}
	if fixture.Context != mldsaContext {
		t.Fatalf("fixture context %q != %q", fixture.Context, mldsaContext)
	}
	if len(fixture.Keys) != 2 {
		t.Fatalf("fixture has %d keys, want 2", len(fixture.Keys))
	}
	if len(fixture.Vectors) != 9 {
		t.Fatalf("fixture has %d vectors, want 9", len(fixture.Vectors))
	}
	return &fixture
}

func (f *mldsaVectorFixture) publicKey(t *testing.T, keyName string) string {
	t.Helper()
	key, ok := f.Keys[keyName]
	if !ok {
		t.Fatalf("missing fixture key %q", keyName)
	}
	return mldsaPublicKeyPrefix + key.PublicKey
}

func (f *mldsaVectorFixture) secretSeed(t *testing.T, keyName string) string {
	t.Helper()
	key, ok := f.Keys[keyName]
	if !ok {
		t.Fatalf("missing fixture key %q", keyName)
	}
	return mldsaSecretSeedPrefix + key.Seed
}

func decodeMldsaBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mldsaVectorContent(t *testing.T, v mldsaVector) []byte {
	t.Helper()
	if v.ContentBase64 != "" {
		return decodeMldsaBase64(t, v.ContentBase64)
	}
	return []byte(v.Content)
}

func mldsaVectorPayload(t *testing.T, v mldsaVector) []byte {
	t.Helper()
	if v.PayloadBase64 != "" {
		return decodeMldsaBase64(t, v.PayloadBase64)
	}
	return []byte(v.Payload)
}

func mldsaVectorOwnSignedContent(t *testing.T, v mldsaVector) []byte {
	t.Helper()
	if v.SignedContentBase64 != nil {
		return decodeMldsaBase64(t, *v.SignedContentBase64)
	}
	if v.SignedContent != nil {
		return []byte(*v.SignedContent)
	}
	return mldsaVectorContent(t, v)
}

func mldsaVectorOwnContext(v mldsaVector) string {
	if v.SignedContext != nil {
		return *v.SignedContext
	}
	return v.Context
}

func mldsaHeaders(msgID string, timestamp time.Time, signature string) http.Header {
	header := http.Header{}
	header.Set(standardwebhooks.HeaderWebhookID, msgID)
	header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(timestamp.Unix()))
	header.Set(standardwebhooks.HeaderWebhookSignature, signature)
	return header
}

func newMldsaWebhook(t *testing.T, endpointID string, publicKeys ...string) *standardwebhooks.WebhookMlDsa {
	t.Helper()
	wh, err := standardwebhooks.NewWebhookMlDsa(endpointID, publicKeys)
	if err != nil {
		t.Fatal(err)
	}
	return wh
}

func newMldsaSigner(t *testing.T, secretSeed string) *standardwebhooks.WebhookMlDsaSigner {
	t.Helper()
	signer, err := standardwebhooks.NewWebhookMlDsaSigner(secretSeed)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func repeatMldsaToken(token string, count int) []string {
	tokens := make([]string, count)
	for i := range tokens {
		tokens[i] = token
	}
	return tokens
}

func TestWebhookMlDsaPositiveVectors(t *testing.T) {
	fixture := loadMldsaFixture(t)
	count := 0
	for _, v := range fixture.Vectors {
		if v.Kind != "positive" {
			continue
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			wh := newMldsaWebhook(t, v.EndpointID, fixture.publicKey(t, v.Key))
			payload := mldsaVectorPayload(t, v)
			header := mldsaHeaders(v.MsgID, time.Unix(v.Timestamp, 0), mldsaSignaturePrefix+v.Signature)
			if err := wh.VerifyIgnoringTimestamp(payload, header); err != nil {
				t.Fatalf("expected vector to verify, got %s", err)
			}
			if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrMessageTooOld) {
				t.Fatalf("expected %s for the old fixture timestamp, got %v", standardwebhooks.ErrMessageTooOld, err)
			}
		})
	}
	if count != 5 {
		t.Fatalf("verified %d positive vectors, want 5", count)
	}
}

func TestWebhookMlDsaNegativeVectors(t *testing.T) {
	fixture := loadMldsaFixture(t)
	count := 0
	for _, v := range fixture.Vectors {
		if v.Kind != "negative" {
			continue
		}
		count++
		t.Run(v.Name, func(t *testing.T) {
			wh := newMldsaWebhook(t, v.EndpointID, fixture.publicKey(t, v.Key))
			header := mldsaHeaders(v.MsgID, time.Unix(v.Timestamp, 0), mldsaSignaturePrefix+v.Signature)
			err := wh.VerifyIgnoringTimestamp(mldsaVectorPayload(t, v), header)
			if !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
				t.Fatalf("expected %s, got %v", standardwebhooks.ErrNoMatchingSignature, err)
			}
		})
	}
	if count != 4 {
		t.Fatalf("rejected %d negative vectors, want 4", count)
	}
}

func TestWebhookMlDsaFixturePrimitives(t *testing.T) {
	fixture := loadMldsaFixture(t)
	for _, v := range fixture.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			key := fixture.Keys[v.Key]
			publicKeyBytes := decodeMldsaBase64(t, key.PublicKey)
			if len(publicKeyBytes) != mldsaPublicKeySize {
				t.Fatalf("public key length %d != %d", len(publicKeyBytes), mldsaPublicKeySize)
			}
			publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKeyBytes)
			if err != nil {
				t.Fatal(err)
			}
			seed := decodeMldsaBase64(t, key.Seed)
			if len(seed) != mldsaSeedSize {
				t.Fatalf("seed length %d != %d", len(seed), mldsaSeedSize)
			}
			privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			if err != nil {
				t.Fatal(err)
			}
			if got := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()); got != key.PublicKey {
				t.Fatalf("derived public key %s != fixture public key %s", got, key.PublicKey)
			}
			signature := decodeMldsaBase64(t, v.Signature)
			if len(signature) != mldsaSignatureSize {
				t.Fatalf("signature length %d != %d", len(signature), mldsaSignatureSize)
			}

			ownContent := mldsaVectorOwnSignedContent(t, v)
			ownContext := mldsaVectorOwnContext(v)
			deterministic, err := privateKey.SignDeterministic(ownContent, &mldsa.Options{Context: ownContext})
			if err != nil {
				t.Fatal(err)
			}
			if got := base64.StdEncoding.EncodeToString(deterministic); got != v.Signature {
				t.Fatalf("deterministic signature %s != fixture signature %s", got, v.Signature)
			}
			if err := mldsa.Verify(publicKey, ownContent, signature, &mldsa.Options{Context: ownContext}); err != nil {
				t.Fatalf("fixture signature does not verify over its own signed inputs: %s", err)
			}

			fixedContent := mldsaVectorContent(t, v)
			fixedErr := mldsa.Verify(publicKey, fixedContent, signature, &mldsa.Options{Context: fixture.Context})
			if v.Kind == "positive" && fixedErr != nil {
				t.Fatalf("positive vector does not verify with the fixed context: %s", fixedErr)
			}
			if v.Kind == "negative" && fixedErr == nil {
				t.Fatal("negative vector verified with the fixed context")
			}
		})
	}
}

func TestWebhookMlDsaSignerPublicKeyFixtures(t *testing.T) {
	fixture := loadMldsaFixture(t)
	for _, keyName := range []string{"primary", "rotated"} {
		t.Run(keyName, func(t *testing.T) {
			signer := newMldsaSigner(t, fixture.secretSeed(t, keyName))
			if got, want := signer.PublicKey(), fixture.publicKey(t, keyName); got != want {
				t.Fatalf("public key %s != %s", got, want)
			}
		})
	}
}

func TestWebhookMlDsaSignerUsesHedgedSigning(t *testing.T) {
	fixture := loadMldsaFixture(t)
	v := mldsaVectorByName(t, fixture, "json")
	signer := newMldsaSigner(t, fixture.secretSeed(t, v.Key))
	payload := mldsaVectorPayload(t, v)
	timestamp := time.Unix(v.Timestamp, 0)

	first, err := signer.Sign(v.EndpointID, v.MsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	second, err := signer.Sign(v.EndpointID, v.MsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	deterministic := mldsaSignaturePrefix + v.Signature
	if first == deterministic {
		t.Fatal("public Sign must use hedged signing, not the deterministic signature")
	}
	if first == second {
		t.Fatal("public Sign must produce distinct signatures for the same input")
	}

	wh := newMldsaWebhook(t, v.EndpointID, signer.PublicKey())
	for name, signature := range map[string]string{"first": first, "second": second} {
		if err := wh.VerifyIgnoringTimestamp(payload, mldsaHeaders(v.MsgID, timestamp, signature)); err != nil {
			t.Fatalf("%s hedged signature does not verify: %s", name, err)
		}
	}
}

func TestWebhookMlDsaSignAndVerifyPayloads(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	binaryPayload := decodeMldsaBase64(t, mldsaVectorByName(t, fixture, "binary-payload").PayloadBase64)
	testCases := []struct {
		name    string
		payload []byte
	}{
		{"json", []byte(`{"test": 2432232314}`)},
		{"empty", []byte{}},
		{"utf8", []byte(`{"test":"ünïcödé ✓"}`)},
		{"binary", binaryPayload},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			const endpointID = "ep_1"
			timestamp := time.Now()
			signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			body, ok := strings.CutPrefix(signature, mldsaSignaturePrefix)
			if !ok {
				t.Fatalf("signature %q does not start with %q", signature, mldsaSignaturePrefix)
			}
			if len(body) != mldsaSignatureBase64Chars {
				t.Fatalf("signature base64 length %d != %d", len(body), mldsaSignatureBase64Chars)
			}
			if decoded := decodeMldsaBase64(t, body); len(decoded) != mldsaSignatureSize {
				t.Fatalf("signature length %d != %d", len(decoded), mldsaSignatureSize)
			}

			wh := newMldsaWebhook(t, endpointID, signer.PublicKey())
			header := mldsaHeaders(defaultMsgID, timestamp, signature)
			if err := wh.Verify(tc.payload, header); err != nil {
				t.Fatalf("expected signature to verify, got %s", err)
			}

			tampered := append(append([]byte{}, tc.payload...), ' ')
			if err := wh.Verify(tampered, header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
				t.Fatalf("expected %s for a payload with one extra byte, got %v", standardwebhooks.ErrNoMatchingSignature, err)
			}
		})
	}
}

func mldsaVectorByName(t *testing.T, fixture *mldsaVectorFixture, name string) mldsaVector {
	t.Helper()
	for _, v := range fixture.Vectors {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("missing fixture vector %q", name)
	return mldsaVector{}
}

func TestWebhookMlDsaTrustedKeysAndRotation(t *testing.T) {
	fixture := loadMldsaFixture(t)
	primary := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	rotated := newMldsaSigner(t, fixture.secretSeed(t, "rotated"))
	const endpointID = "ep_1"
	timestamp := time.Now()
	payload := []byte(defaultPayload)
	primarySignature, err := primary.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	rotatedSignature, err := rotated.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}

	wh := newMldsaWebhook(t, endpointID, rotated.PublicKey(), primary.PublicKey())
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, primarySignature)); err != nil {
		t.Fatalf("expected the primary signature to verify, got %s", err)
	}
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, rotatedSignature)); err != nil {
		t.Fatalf("expected the rotated signature to verify, got %s", err)
	}

	primaryOnly := newMldsaWebhook(t, endpointID, primary.PublicKey())
	if err := primaryOnly.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, rotatedSignature)); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
		t.Fatalf("expected %s for an untrusted rotated key, got %v", standardwebhooks.ErrNoMatchingSignature, err)
	}
	rotatedOnly := newMldsaWebhook(t, endpointID, rotated.PublicKey())
	if err := rotatedOnly.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, primarySignature)); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
		t.Fatalf("expected %s for an untrusted primary key, got %v", standardwebhooks.ErrNoMatchingSignature, err)
	}
}

func TestWebhookMlDsaRejectsWrongMessageInputs(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Unix(time.Now().Unix(), 0)
	payload := []byte(defaultPayload)
	signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())

	testCases := []struct {
		name        string
		verifier    *standardwebhooks.WebhookMlDsa
		payload     []byte
		header      http.Header
		expectedErr error
	}{
		{
			name:        "wrong endpoint id",
			verifier:    newMldsaWebhook(t, "ep_2", signer.PublicKey()),
			payload:     payload,
			header:      mldsaHeaders(defaultMsgID, timestamp, signature),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "wrong message id",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeaders("msg_other", timestamp, signature),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "wrong timestamp",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeaders(defaultMsgID, timestamp.Add(time.Second), signature),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "wrong payload",
			verifier:    wh,
			payload:     append(append([]byte{}, payload...), ' '),
			header:      mldsaHeaders(defaultMsgID, timestamp, signature),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "v1 version token",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeaders(defaultMsgID, timestamp, strings.Replace(signature, mldsaSignaturePrefix, "v1,", 1)),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "v2a version token",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeaders(defaultMsgID, timestamp, strings.Replace(signature, mldsaSignaturePrefix, "v2a,", 1)),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "unknown version token",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeaders(defaultMsgID, timestamp, strings.Replace(signature, mldsaSignaturePrefix, "v3x,", 1)),
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "missing id header",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeadersWithout(standardwebhooks.HeaderWebhookID, defaultMsgID, timestamp, signature),
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
		{
			name:        "missing timestamp header",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeadersWithout(standardwebhooks.HeaderWebhookTimestamp, defaultMsgID, timestamp, signature),
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
		{
			name:        "missing signature header",
			verifier:    wh,
			payload:     payload,
			header:      mldsaHeadersWithout(standardwebhooks.HeaderWebhookSignature, defaultMsgID, timestamp, signature),
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.verifier.Verify(tc.payload, tc.header)
			if !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected %s, got %v", tc.expectedErr, err)
			}
		})
	}
}

func mldsaHeadersWithout(headerName string, msgID string, timestamp time.Time, signature string) http.Header {
	header := mldsaHeaders(msgID, timestamp, signature)
	header.Del(headerName)
	return header
}

func TestWebhookMlDsaConstructorErrors(t *testing.T) {
	fixture := loadMldsaFixture(t)
	encodedPublic := fixture.Keys["primary"].PublicKey
	validPublic := mldsaPublicKeyPrefix + encodedPublic
	testCases := []struct {
		name        string
		endpointID  string
		publicKeys  []string
		expectedErr error
	}{
		{"empty key list", "ep_1", []string{}, standardwebhooks.ErrNoPublicKeys},
		{"nil key list", "ep_1", nil, standardwebhooks.ErrNoPublicKeys},
		{"missing prefix", "ep_1", []string{encodedPublic}, standardwebhooks.ErrInvalidPublicKey},
		{"old whpk_ prefix", "ep_1", []string{"whpk_" + encodedPublic}, standardwebhooks.ErrInvalidPublicKey},
		{"whsec_ prefix", "ep_1", []string{"whsec_" + encodedPublic}, standardwebhooks.ErrInvalidPublicKey},
		{"secret seed prefix", "ep_1", []string{mldsaSecretSeedPrefix + fixture.Keys["primary"].Seed}, standardwebhooks.ErrInvalidPublicKey},
		{"empty key body", "ep_1", []string{"whpqpk_"}, standardwebhooks.ErrInvalidPublicKey},
		{"invalid base64", "ep_1", []string{"whpqpk_!!!"}, standardwebhooks.ErrInvalidPublicKey},
		{"key length 31", "ep_1", []string{"whpqpk_" + base64.StdEncoding.EncodeToString(make([]byte, 31))}, standardwebhooks.ErrInvalidPublicKey},
		{"key length 1951", "ep_1", []string{"whpqpk_" + base64.StdEncoding.EncodeToString(make([]byte, 1951))}, standardwebhooks.ErrInvalidPublicKey},
		{"key length 1953", "ep_1", []string{"whpqpk_" + base64.StdEncoding.EncodeToString(make([]byte, 1953))}, standardwebhooks.ErrInvalidPublicKey},
		{"non-canonical base64 padding", "ep_1", []string{mldsaPublicKeyPrefix + tweakBase64Padding(encodedPublic)}, standardwebhooks.ErrInvalidPublicKey},
		{"carriage return inside base64", "ep_1", []string{mldsaPublicKeyPrefix + encodedPublic[:100] + "\r" + encodedPublic[100:]}, standardwebhooks.ErrInvalidPublicKey},
		{"line feed inside base64", "ep_1", []string{mldsaPublicKeyPrefix + encodedPublic[:100] + "\n" + encodedPublic[100:]}, standardwebhooks.ErrInvalidPublicKey},
		{"CRLF inside base64", "ep_1", []string{mldsaPublicKeyPrefix + encodedPublic[:100] + "\r\n" + encodedPublic[100:]}, standardwebhooks.ErrInvalidPublicKey},
		{"trailing base64 padding", "ep_1", []string{validPublic + "="}, standardwebhooks.ErrInvalidPublicKey},
		{"one invalid key in the list", "ep_1", []string{validPublic, "whpqpk_"}, standardwebhooks.ErrInvalidPublicKey},
		{"empty endpoint id", "", []string{validPublic}, standardwebhooks.ErrInvalidEndpointID},
		{"endpoint id with a dot", "ep.1", []string{validPublic}, standardwebhooks.ErrInvalidEndpointID},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			wh, err := standardwebhooks.NewWebhookMlDsa(tc.endpointID, tc.publicKeys)
			if wh != nil || !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected %s, got %v", tc.expectedErr, err)
			}
		})
	}

	for name, wrapped := range map[string]string{
		"surrounding tab and newline": "\t" + validPublic + "\n",
		"surrounding CRLF":            "\r\n" + validPublic + "\r\n",
		"surrounding spaces":          " " + validPublic + " ",
	} {
		t.Run(name, func(t *testing.T) {
			wh, err := standardwebhooks.NewWebhookMlDsa("ep_1", []string{wrapped})
			if err != nil {
				t.Fatalf("expected the trimmed key to be accepted, got %s", err)
			}
			if wh == nil {
				t.Fatal("expected a verifier, got nil")
			}
		})
	}
}

func TestWebhookMlDsaSignerConstructorErrors(t *testing.T) {
	fixture := loadMldsaFixture(t)
	encodedSeed := fixture.Keys["primary"].Seed
	validSeed := mldsaSecretSeedPrefix + encodedSeed
	testCases := []struct {
		name      string
		secretKey string
	}{
		{"missing prefix", encodedSeed},
		{"public key instead of seed", fixture.publicKey(t, "primary")},
		{"old whsk_ prefix", "whsk_" + encodedSeed},
		{"empty seed body", "whpqsk_"},
		{"invalid base64", "whpqsk_!!!"},
		{"seed length 31", "whpqsk_" + base64.StdEncoding.EncodeToString(make([]byte, 31))},
		{"seed length 33", "whpqsk_" + base64.StdEncoding.EncodeToString(make([]byte, 33))},
		{"seed length 64", "whpqsk_" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
		{"non-canonical base64 padding", mldsaSecretSeedPrefix + tweakBase64Padding(encodedSeed)},
		{"carriage return inside base64", mldsaSecretSeedPrefix + encodedSeed[:10] + "\r" + encodedSeed[10:]},
		{"line feed inside base64", mldsaSecretSeedPrefix + encodedSeed[:10] + "\n" + encodedSeed[10:]},
		{"CRLF inside base64", mldsaSecretSeedPrefix + encodedSeed[:10] + "\r\n" + encodedSeed[10:]},
		{"trailing base64 padding", validSeed + "="},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := standardwebhooks.NewWebhookMlDsaSigner(tc.secretKey)
			if signer != nil || !errors.Is(err, standardwebhooks.ErrInvalidSecretKey) {
				t.Fatalf("expected %s, got %v", standardwebhooks.ErrInvalidSecretKey, err)
			}
		})
	}

	for name, wrapped := range map[string]string{
		"surrounding tab and newline": "\t" + validSeed + "\n",
		"surrounding CRLF":            "\r\n" + validSeed + "\r\n",
		"surrounding spaces":          " " + validSeed + " ",
	} {
		t.Run(name, func(t *testing.T) {
			signer, err := standardwebhooks.NewWebhookMlDsaSigner(wrapped)
			if err != nil {
				t.Fatalf("expected the trimmed seed to be accepted, got %s", err)
			}
			if signer == nil {
				t.Fatal("expected a signer, got nil")
			}
			if got, want := signer.PublicKey(), fixture.publicKey(t, "primary"); got != want {
				t.Fatalf("public key %s != %s", got, want)
			}
		})
	}
}

func TestWebhookMlDsaSignerRejectsInvalidEndpointID(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	for _, endpointID := range []string{"", "ep.1", "ep."} {
		if _, err := signer.Sign(endpointID, defaultMsgID, time.Now(), []byte(defaultPayload)); !errors.Is(err, standardwebhooks.ErrInvalidEndpointID) {
			t.Errorf("Sign(%q): expected %s, got %v", endpointID, standardwebhooks.ErrInvalidEndpointID, err)
		}
	}
}

func TestWebhookMlDsaTimestampTolerance(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	payload := []byte(defaultPayload)
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())
	now := time.Now()
	oldTimestamp := now.Add(-tolerance - time.Minute)
	futureTimestamp := now.Add(tolerance + time.Minute)
	testCases := []struct {
		name               string
		timestamp          time.Time
		payload            []byte
		noEnforceTimestamp bool
		expectedErr        error
	}{
		{name: "valid timestamp", timestamp: now, payload: payload},
		{name: "old timestamp fails", timestamp: oldTimestamp, payload: payload, expectedErr: standardwebhooks.ErrMessageTooOld},
		{name: "new timestamp fails", timestamp: futureTimestamp, payload: payload, expectedErr: standardwebhooks.ErrMessageTooNew},
		{name: "old timestamp passes when ignoring tolerance", timestamp: oldTimestamp, payload: payload, noEnforceTimestamp: true},
		{name: "new timestamp passes when ignoring tolerance", timestamp: futureTimestamp, payload: payload, noEnforceTimestamp: true},
		{name: "old timestamp is checked before the signature", timestamp: oldTimestamp, payload: append(append([]byte{}, payload...), ' '), expectedErr: standardwebhooks.ErrMessageTooOld},
		{name: "new timestamp is checked before the signature", timestamp: futureTimestamp, payload: append(append([]byte{}, payload...), ' '), expectedErr: standardwebhooks.ErrMessageTooNew},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signature, err := signer.Sign(endpointID, defaultMsgID, tc.timestamp, payload)
			if err != nil {
				t.Fatal(err)
			}
			header := mldsaHeaders(defaultMsgID, tc.timestamp, signature)
			if tc.noEnforceTimestamp {
				err = wh.VerifyIgnoringTimestamp(tc.payload, header)
			} else {
				err = wh.Verify(tc.payload, header)
			}
			if tc.expectedErr == nil && err != nil {
				t.Fatalf("expected no error, got %s", err)
			}
			if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected %s, got %v", tc.expectedErr, err)
			}
		})
	}
}

func TestWebhookMlDsaCanonicalTimestampHeaders(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Unix(time.Now().Unix(), 0)
	payload := []byte(defaultPayload)
	signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())
	value := fmt.Sprint(timestamp.Unix())
	headersFor := func(timestampHeader string, signatureHeader string) http.Header {
		header := http.Header{}
		header.Set(standardwebhooks.HeaderWebhookID, defaultMsgID)
		header.Set(standardwebhooks.HeaderWebhookTimestamp, timestampHeader)
		header.Set(standardwebhooks.HeaderWebhookSignature, signatureHeader)
		return header
	}

	for _, malformed := range []string{
		value + "abc",
		value + " ",
		" " + value,
		value + ".5",
		"+" + value,
		"-" + value,
		"0" + value,
		"00",
		"01",
		"9007199254740992",
	} {
		header := headersFor(malformed, signature)
		if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
			t.Errorf("timestamp %q: expected %s, got %v", malformed, standardwebhooks.ErrInvalidHeaders, err)
		}
		if err := wh.VerifyIgnoringTimestamp(payload, header); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
			t.Errorf("timestamp %q ignoring tolerance: expected %s, got %v", malformed, standardwebhooks.ErrInvalidHeaders, err)
		}
	}

	const maxSafeTimestamp = int64(9007199254740991)
	maxSafeSignature, err := signer.Sign(endpointID, defaultMsgID, time.Unix(maxSafeTimestamp, 0), payload)
	if err != nil {
		t.Fatal(err)
	}
	header := headersFor(fmt.Sprint(maxSafeTimestamp), maxSafeSignature)
	if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrMessageTooNew) {
		t.Errorf("maximum timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooNew, err)
	}
	if err := wh.VerifyIgnoringTimestamp(payload, header); err != nil {
		t.Errorf("maximum timestamp ignoring tolerance: expected nil, got %v", err)
	}

	zeroSignature, err := signer.Sign(endpointID, defaultMsgID, time.Unix(0, 0), payload)
	if err != nil {
		t.Fatal(err)
	}
	header = headersFor("0", zeroSignature)
	if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrMessageTooOld) {
		t.Errorf("zero timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooOld, err)
	}
	if err := wh.VerifyIgnoringTimestamp(payload, header); err != nil {
		t.Errorf("zero timestamp ignoring tolerance: expected nil, got %v", err)
	}
}

func TestWebhookMlDsaHeaderLimits(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Now()
	payload := []byte(defaultPayload)
	signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())

	fillerLength := 32768 - len(signature) - 1
	atLimit := signature + " v1," + strings.Repeat("A", fillerLength-3)
	if len(atLimit) != 32768 {
		t.Fatalf("header length %d != 32768", len(atLimit))
	}
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, atLimit)); err != nil {
		t.Fatalf("expected a 32768 byte header to verify, got %s", err)
	}
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, atLimit+"A")); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a 32769 byte header, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	multibyte := signature + " v1," + strings.Repeat("é", 16400)
	if len([]rune(multibyte)) >= 32768 || len([]byte(multibyte)) <= 32768 {
		t.Fatalf("unexpected multibyte header length: %d bytes, %d runes", len([]byte(multibyte)), len([]rune(multibyte)))
	}
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, multibyte)); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a multibyte header over 32768 bytes, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	accepted := strings.Join(append([]string{signature}, repeatMldsaToken("v1,AAAA", 31)...), " ")
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, accepted)); err != nil {
		t.Fatalf("expected 32 tokens to verify, got %s", err)
	}
	rejected := strings.Join(append([]string{signature}, repeatMldsaToken("v1,AAAA", 32)...), " ")
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, rejected)); !errors.Is(err, standardwebhooks.ErrTooManySignatures) {
		t.Fatalf("expected %s for 33 tokens, got %v", standardwebhooks.ErrTooManySignatures, err)
	}
}

func TestWebhookMlDsaSignatureCandidates(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Now()
	payload := []byte(defaultPayload)
	signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())
	testCases := []struct {
		name        string
		tokens      []string
		expectedErr error
	}{
		{"seven malformed v3h candidates then valid", append(repeatMldsaToken("v3h,AAAA", 7), signature), nil},
		{"eight malformed v3h candidates consume valid", append(repeatMldsaToken("v3h,AAAA", 8), signature), standardwebhooks.ErrNoMatchingSignature},
		{"malformed base64 v3h candidate counts", append(repeatMldsaToken("v3h,AAAA", 7), "v3h,not-base64!", signature), standardwebhooks.ErrNoMatchingSignature},
		{"prefix-only v3h candidate counts", append(repeatMldsaToken("v3h,AAAA", 7), "v3h,", signature), standardwebhooks.ErrNoMatchingSignature},
		{"nonmatching v1 versions do not consume candidates", append(repeatMldsaToken("v1,AAAA", 8), signature), nil},
		{"nonmatching v2a versions do not consume candidates", append(repeatMldsaToken("v2a,AAAA", 8), signature), nil},
		{"unknown versions do not consume candidates", append(repeatMldsaToken("v3x,AAAA", 8), signature), nil},
		{"tokens without a version delimiter do not consume candidates", append(repeatMldsaToken("v3h", 8), signature), nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header := mldsaHeaders(defaultMsgID, timestamp, strings.Join(tc.tokens, " "))
			err := wh.Verify(payload, header)
			if tc.expectedErr == nil && err != nil {
				t.Fatalf("expected no error, got %s", err)
			}
			if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected %s, got %v", tc.expectedErr, err)
			}
		})
	}
}

func TestWebhookMlDsaSignatureEncodings(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Now()
	payload := []byte(defaultPayload)
	signature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	body, ok := strings.CutPrefix(signature, mldsaSignaturePrefix)
	if !ok || len(body) != mldsaSignatureBase64Chars {
		t.Fatalf("unexpected signature %q", signature)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())
	if err := wh.Verify(payload, mldsaHeaders(defaultMsgID, timestamp, signature)); err != nil {
		t.Fatalf("expected valid signature to verify, got %s", err)
	}

	encoded3308 := base64.StdEncoding.EncodeToString(make([]byte, 3308))
	if len(encoded3308) != mldsaSignatureBase64Chars {
		t.Fatalf("encoded 3308 byte signature length %d != %d", len(encoded3308), mldsaSignatureBase64Chars)
	}
	testCases := []struct {
		name  string
		token string
	}{
		{"empty base64 body", "v3h,"},
		{"token without comma", "v3h"},
		{"body length 4411", "v3h," + body[:4411]},
		{"body length 4413", "v3h," + body + "A"},
		{"invalid base64 character", "v3h," + "!" + body[1:]},
		{"carriage return and line feed inside base64", "v3h," + body[:10] + "\r\n" + body[10:]},
		{"line feed inside base64", "v3h," + body[:10] + "\n" + body[10:]},
		{"trailing base64 padding", "v3h," + body + "="},
		{"double trailing base64 padding", "v3h," + body + "=="},
		{"decoded length 3308", "v3h," + encoded3308},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header := mldsaHeaders(defaultMsgID, timestamp, tc.token)
			if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
				t.Fatalf("expected %s, got %v", standardwebhooks.ErrNoMatchingSignature, err)
			}
		})
	}
}

func TestWebhookMlDsaRejectsVerificationFailures(t *testing.T) {
	fixture := loadMldsaFixture(t)
	signer := newMldsaSigner(t, fixture.secretSeed(t, "primary"))
	const endpointID = "ep_1"
	timestamp := time.Now()
	payload := []byte(defaultPayload)
	validSignature, err := signer.Sign(endpointID, defaultMsgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	wh := newMldsaWebhook(t, endpointID, signer.PublicKey())

	validBytes := decodeMldsaBase64(t, strings.TrimPrefix(validSignature, mldsaSignaturePrefix))
	mutated := bytes.Clone(validBytes)
	mutated[len(mutated)-1] ^= 1
	zeroSignature := base64.StdEncoding.EncodeToString(make([]byte, mldsaSignatureSize))
	for name, signature := range map[string]string{
		"zero signature":    "v3h," + zeroSignature,
		"mutated signature": "v3h," + base64.StdEncoding.EncodeToString(mutated),
	} {
		t.Run(name, func(t *testing.T) {
			header := mldsaHeaders(defaultMsgID, timestamp, signature)
			if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
				t.Fatalf("expected %s, got %v", standardwebhooks.ErrNoMatchingSignature, err)
			}
		})
	}
}
