package standardwebhooks_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

// Test-only keys from the spec. Never use them for anything else.
const (
	asymmetricSecretKey  = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
	asymmetricPublicKey  = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
	asymmetricEndpointID = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
	// An unrelated key, used for testing key lists
	asymmetricOtherSecretKey = "whsk_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSwMfKQ9r8GKYo="
)

func asymmetricSigner(t *testing.T, secretKey string) *standardwebhooks.WebhookAsymmetricSigner {
	t.Helper()
	signer, err := standardwebhooks.NewWebhookAsymmetricSigner(secretKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func asymmetricSign(t *testing.T, signer *standardwebhooks.WebhookAsymmetricSigner, endpointID string, msgID string, timestamp time.Time, payload []byte) string {
	t.Helper()
	signature, err := signer.Sign(endpointID, msgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func asymmetricHeaders(msgID string, signature string, timestamp time.Time) http.Header {
	header := http.Header{}
	header.Set(standardwebhooks.HeaderWebhookID, msgID)
	header.Set(standardwebhooks.HeaderWebhookSignature, signature)
	header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(timestamp.Unix()))
	return header
}

func TestWebhookAsymmetricSpecVector(t *testing.T) {
	msgID := "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W"
	timestamp := time.Unix(1674087231, 0)
	payload := []byte(`{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`)
	signature := "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="

	signer := asymmetricSigner(t, asymmetricSecretKey)
	if pk := signer.PublicKey(); pk != asymmetricPublicKey {
		t.Fatalf("public key %s != expected public key %s", pk, asymmetricPublicKey)
	}

	digest, err := standardwebhooks.AsymmetricSignedContentHash(asymmetricEndpointID, msgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}
	if d := base64.StdEncoding.EncodeToString(digest); d != "YXCi5iN+rjB+iEb6bvg1XbWbVBL+r2S+as3k3n1Ih/A=" {
		t.Fatalf("unexpected digest %s", d)
	}

	if s := asymmetricSign(t, signer, asymmetricEndpointID, msgID, timestamp, payload); s != signature {
		t.Fatalf("signature %s != expected signature %s", s, signature)
	}

	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}

	header := asymmetricHeaders(msgID, signature, timestamp)
	if err := wh.VerifyIgnoringTimestamp(payload, header); err != nil {
		t.Fatalf("expected spec vector to verify, got %s", err)
	}
	if err := wh.Verify(payload, header); !errors.Is(err, standardwebhooks.ErrMessageTooOld) {
		t.Fatalf("expected %s, got %v", standardwebhooks.ErrMessageTooOld, err)
	}
}

func TestWebhookAsymmetric(t *testing.T) {
	privateKey := asymmetricSigner(t, asymmetricSecretKey)
	otherPublicKey := asymmetricSigner(t, asymmetricOtherSecretKey).PublicKey()

	testCases := []struct {
		name               string
		publicKeys         []string
		endpointID         string
		signingKey         *standardwebhooks.WebhookAsymmetricSigner
		timestamp          time.Time
		modify             func(header http.Header, payload *[]byte)
		noEnforceTimestamp bool
		expectedErr        error
	}{
		{
			name:       "valid signature is valid",
			signingKey: privateKey,
		},
		{
			name:       "v1 entry followed by a valid signature is valid",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Set("webhook-signature", "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= "+header.Get("webhook-signature"))
			},
		},
		{
			name:       "malformed entries followed by a valid signature is valid",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Set("webhook-signature", ",,, v2a v2a,not-base64 v2a,AAAA v1a,abc  "+header.Get("webhook-signature"))
			},
		},
		{
			name:       "signature by the second key in the list is valid",
			publicKeys: []string{otherPublicKey, asymmetricPublicKey},
			signingKey: privateKey,
		},
		{
			name:        "signature by a key not in the list is invalid",
			publicKeys:  []string{otherPublicKey},
			signingKey:  privateKey,
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:        "wrong endpoint id is invalid",
			endpointID:  "ep_other",
			signingKey:  privateKey,
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:       "tampered payload is invalid",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				*payload = []byte(`{"test": 2432232315}`)
			},
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:       "valid signature with another version is invalid",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Set("webhook-signature", strings.Replace(header.Get("webhook-signature"), "v2a,", "v1a,", 1))
			},
			expectedErr: standardwebhooks.ErrNoMatchingSignature,
		},
		{
			name:       "missing id returns error",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Del("webhook-id")
			},
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
		{
			name:       "missing timestamp returns error",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Del("webhook-timestamp")
			},
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
		{
			name:       "missing signature returns error",
			signingKey: privateKey,
			modify: func(header http.Header, payload *[]byte) {
				header.Del("webhook-signature")
			},
			expectedErr: standardwebhooks.ErrRequiredHeaders,
		},
		{
			name:        "old timestamp fails",
			signingKey:  privateKey,
			timestamp:   time.Now().Add(tolerance*-1 - time.Second),
			expectedErr: standardwebhooks.ErrMessageTooOld,
		},
		{
			name:        "new timestamp fails",
			signingKey:  privateKey,
			timestamp:   time.Now().Add(tolerance + time.Second),
			expectedErr: standardwebhooks.ErrMessageTooNew,
		},
		{
			name:               "old timestamp passes when ignoring tolerance",
			signingKey:         privateKey,
			timestamp:          time.Now().Add(tolerance*-1 - time.Second),
			noEnforceTimestamp: true,
		},
	}

	for _, tc := range testCases {
		publicKeys := tc.publicKeys
		if publicKeys == nil {
			publicKeys = []string{asymmetricPublicKey}
		}
		endpointID := tc.endpointID
		if endpointID == "" {
			endpointID = asymmetricEndpointID
		}
		timestamp := tc.timestamp
		if timestamp.IsZero() {
			timestamp = time.Now()
		}

		payload := defaultPayload
		header := asymmetricHeaders(defaultMsgID, asymmetricSign(t, tc.signingKey, asymmetricEndpointID, defaultMsgID, timestamp, payload), timestamp)
		if tc.modify != nil {
			tc.modify(header, &payload)
		}

		wh, err := standardwebhooks.NewWebhookAsymmetric(endpointID, publicKeys)
		if err != nil {
			t.Errorf("%s: %s", tc.name, err)
			continue
		}
		if tc.noEnforceTimestamp {
			err = wh.VerifyIgnoringTimestamp(payload, header)
		} else {
			err = wh.Verify(payload, header)
		}
		if tc.expectedErr == nil && err != nil {
			t.Errorf("%s: failed with err %s but shouldn't have", tc.name, err)
		} else if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.expectedErr, err)
		}
	}
}

func TestWebhookAsymmetricConstructorErrors(t *testing.T) {
	testCases := []struct {
		name        string
		publicKeys  []string
		endpointID  string
		expectedErr error
	}{
		{"no public keys", []string{}, asymmetricEndpointID, standardwebhooks.ErrNoPublicKeys},
		{"nil public keys", nil, asymmetricEndpointID, standardwebhooks.ErrNoPublicKeys},
		{"missing whpk_ prefix", []string{strings.TrimPrefix(asymmetricPublicKey, "whpk_")}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"whsec_ prefix", []string{"whsec_" + strings.TrimPrefix(asymmetricPublicKey, "whpk_")}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"invalid base64", []string{"whpk_not base64!"}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"key too short", []string{"whpk_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"empty key", []string{"whpk_"}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"one invalid key in the list", []string{asymmetricPublicKey, "whpk_"}, asymmetricEndpointID, standardwebhooks.ErrInvalidPublicKey},
		{"empty endpoint id", []string{asymmetricPublicKey}, "", standardwebhooks.ErrInvalidEndpointID},
		{"endpoint id with a dot", []string{asymmetricPublicKey}, "ep_abc.def", standardwebhooks.ErrInvalidEndpointID},
	}

	for _, tc := range testCases {
		wh, err := standardwebhooks.NewWebhookAsymmetric(tc.endpointID, tc.publicKeys)
		if wh != nil || !errors.Is(err, tc.expectedErr) {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.expectedErr, err)
		}
	}
}

func TestWebhookAsymmetricChallengeResponse(t *testing.T) {
	challenge := "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="
	expected := "v2a,t0RDFhzk7OtVzgvMsjuXnodSWuby2BVX+zPqw2/ksUk="
	otherPublicKey := asymmetricSigner(t, asymmetricOtherSecretKey).PublicKey()

	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey, otherPublicKey})
	if err != nil {
		t.Fatal(err)
	}

	response := wh.EndpointVerificationResponse(challenge)
	if response != expected {
		t.Fatalf("challenge response %s != expected challenge response %s", response, expected)
	}
}

func TestWebhookAsymmetricVerifyChallengeResponse(t *testing.T) {
	challenge := "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="
	header := "v2a,t0RDFhzk7OtVzgvMsjuXnodSWuby2BVX+zPqw2/ksUk="
	otherPublicKey := asymmetricSigner(t, asymmetricOtherSecretKey).PublicKey()

	// The matching key is the second one in the list
	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{otherPublicKey, asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}

	if err := wh.VerifyEndpointVerificationResponse(challenge, header); err != nil {
		t.Fatalf("expected challenge response to be valid, got %s", err)
	}

	if err := wh.VerifyEndpointVerificationResponse(challenge, "v2,abc "+header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
		t.Fatalf("expected %s for a list of signatures, got %v", standardwebhooks.ErrNoMatchingSignature, err)
	}

	if err := wh.VerifyEndpointVerificationResponse("wrong-challenge", header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
		t.Fatalf("expected %s, got %v", standardwebhooks.ErrNoMatchingSignature, err)
	}

	wh, err = standardwebhooks.NewWebhookAsymmetric("ep_other", []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := wh.VerifyEndpointVerificationResponse(challenge, header); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
		t.Fatalf("expected %s for another endpoint id, got %v", standardwebhooks.ErrNoMatchingSignature, err)
	}
}

func TestWebhookAsymmetricSignerConstructorErrors(t *testing.T) {
	testCases := []struct {
		name      string
		secretKey string
	}{
		{"missing whsk_ prefix", strings.TrimPrefix(asymmetricSecretKey, "whsk_")},
		{"whpk_ key instead of whsk_", asymmetricPublicKey},
		{"invalid base64", "whsk_not base64!"},
		{"key too short", "whsk_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"},
		{"key too long", "whsk_" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
		{"empty key", "whsk_"},
	}

	for _, tc := range testCases {
		signer, err := standardwebhooks.NewWebhookAsymmetricSigner(tc.secretKey)
		if signer != nil || !errors.Is(err, standardwebhooks.ErrInvalidSecretKey) {
			t.Errorf("%s: expected %s, got %v", tc.name, standardwebhooks.ErrInvalidSecretKey, err)
		}
	}
}

func TestWebhookAsymmetricSignInvalidEndpointID(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	for _, endpointID := range []string{"", "ep_abc.def"} {
		if _, err := signer.Sign(endpointID, defaultMsgID, time.Now(), defaultPayload); !errors.Is(err, standardwebhooks.ErrInvalidEndpointID) {
			t.Errorf("Sign(%q): expected %s, got %v", endpointID, standardwebhooks.ErrInvalidEndpointID, err)
		}
		if _, err := standardwebhooks.AsymmetricSignedContentHash(endpointID, defaultMsgID, time.Now(), defaultPayload); !errors.Is(err, standardwebhooks.ErrInvalidEndpointID) {
			t.Errorf("AsymmetricSignedContentHash(%q): expected %s, got %v", endpointID, standardwebhooks.ErrInvalidEndpointID, err)
		}
	}
}

func TestFormatAsymmetricSignature(t *testing.T) {
	signature := bytes.Repeat([]byte{0xab}, ed25519.SignatureSize)
	formatted, err := standardwebhooks.FormatAsymmetricSignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	encoded, ok := strings.CutPrefix(formatted, "v2a,")
	if !ok {
		t.Fatalf("expected v2a prefix, got %s", formatted)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, signature) {
		t.Fatalf("formatted signature %s doesn't round-trip", formatted)
	}

	for _, size := range []int{0, 32, 63, 65} {
		if _, err := standardwebhooks.FormatAsymmetricSignature(make([]byte, size)); !errors.Is(err, standardwebhooks.ErrInvalidSignature) {
			t.Errorf("size %d: expected %s, got %v", size, standardwebhooks.ErrInvalidSignature, err)
		}
	}
}

func TestFormatAsymmetricPublicKey(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(asymmetricPublicKey, "whpk_"))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Fatalf("bad test key: %v", err)
	}
	prefix, _ := hex.DecodeString("302a300506032b6570032100")
	der := append(append([]byte{}, prefix...), raw...)

	for name, key := range map[string][]byte{"raw": raw, "DER": der} {
		formatted, err := standardwebhooks.FormatAsymmetricPublicKey(key)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if formatted != asymmetricPublicKey {
			t.Errorf("%s: expected %s, got %s", name, asymmetricPublicKey, formatted)
		}
	}

	badDER := append([]byte{}, der...)
	badDER[0] = 0x31
	for name, key := range map[string][]byte{"31 bytes": raw[:31], "33 bytes": append(append([]byte{}, raw...), 0), "wrong DER prefix": badDER} {
		if _, err := standardwebhooks.FormatAsymmetricPublicKey(key); !errors.Is(err, standardwebhooks.ErrInvalidPublicKey) {
			t.Errorf("%s: expected %s, got %v", name, standardwebhooks.ErrInvalidPublicKey, err)
		}
	}
}

func TestWebhookAsymmetricSignAndVerify(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	timestamp := time.Now()

	// HSM flow: sign the hash externally, then format
	digest, err := standardwebhooks.AsymmetricSignedContentHash(asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(asymmetricSecretKey, "whsk_"))
	hsmSignature, err := standardwebhooks.FormatAsymmetricSignature(ed25519.Sign(ed25519.NewKeyFromSeed(seed), digest))
	if err != nil {
		t.Fatal(err)
	}

	signature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	if signature != hsmSignature {
		t.Fatalf("signer signature %s != HSM flow signature %s", signature, hsmSignature)
	}

	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{signer.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := wh.Verify(defaultPayload, asymmetricHeaders(defaultMsgID, signature, timestamp)); err != nil {
		t.Fatalf("expected signature to verify, got %s", err)
	}
}

func TestWebhookAsymmetricHeaderLimits(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now()
	signature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	headerFor := func(value string) http.Header {
		header := asymmetricHeaders(defaultMsgID, value, timestamp)
		return header
	}

	fillerLength := 32768 - len(signature) - 1
	atLimit := signature + " v1," + strings.Repeat("A", fillerLength-3)
	if len(atLimit) != 32768 {
		t.Fatalf("header length %d != 32768", len(atLimit))
	}
	if err := wh.Verify(defaultPayload, headerFor(atLimit)); err != nil {
		t.Fatalf("expected a 32768 byte header to verify, got %s", err)
	}
	if err := wh.Verify(defaultPayload, headerFor(atLimit+"A")); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a 32769 byte header, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	multibyte := signature + " v1," + strings.Repeat("é", 16400)
	if len(multibyte) <= 32768 || utf8.RuneCountInString(multibyte) >= 32768 {
		t.Fatalf("unexpected multibyte header length: %d bytes, %d runes", len(multibyte), utf8.RuneCountInString(multibyte))
	}
	if err := wh.Verify(defaultPayload, headerFor(multibyte)); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a multibyte header over 32768 bytes, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	accepted := signature
	for i := 0; i < 31; i++ {
		accepted += " v1,AAAA"
	}
	if err := wh.Verify(defaultPayload, headerFor(accepted)); err != nil {
		t.Fatalf("expected 32 tokens to verify, got %s", err)
	}
	rejected := signature
	for i := 0; i < 32; i++ {
		rejected += " v1,AAAA"
	}
	if err := wh.Verify(defaultPayload, headerFor(rejected)); !errors.Is(err, standardwebhooks.ErrTooManySignatures) {
		t.Fatalf("expected %s for 33 tokens, got %v", standardwebhooks.ErrTooManySignatures, err)
	}
}

func TestWebhookAsymmetricSignatureCandidates(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now()
	signature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	headersFor := func(value string) http.Header {
		return asymmetricHeaders(defaultMsgID, value, timestamp)
	}
	repeat := func(token string, count int) []string {
		tokens := make([]string, count)
		for i := range tokens {
			tokens[i] = token
		}
		return tokens
	}
	bogus := "v2a,AAAA"
	shortBody := "v2a," + base64.StdEncoding.EncodeToString(make([]byte, 32))
	testCases := []struct {
		name        string
		tokens      []string
		expectedErr error
	}{
		{"malformed entries followed by valid signature is valid", append([]string{",,,", "v2a", "v2a,not-base64", "v2a,AAAA", "v1a,abc"}, signature), nil},
		{"seven malformed v2a candidates then valid", append(repeat(bogus, 7), signature), nil},
		{"eight malformed v2a candidates consume valid", append(repeat(bogus, 8), signature), standardwebhooks.ErrNoMatchingSignature},
		{"malformed v2a token with prefix counts", append(repeat(bogus, 7), "v2a,not-base64!", signature), standardwebhooks.ErrNoMatchingSignature},
		{"wrong length v2a token counts", append(repeat(bogus, 7), shortBody, signature), standardwebhooks.ErrNoMatchingSignature},
		{"prefix-only v2a token counts", append(repeat(bogus, 7), "v2a,", signature), standardwebhooks.ErrNoMatchingSignature},
		{"nonmatching version tokens do not consume v2a candidates", append(repeat("v1,AAAA", 8), signature), nil},
		{"v3h tokens do not consume v2a candidates", append(repeat("v3h,AAAA", 8), signature), nil},
		{"tokens without v2a prefix do not consume candidates", append(repeat("v2a", 8), signature), nil},
	}
	for _, tc := range testCases {
		err := wh.Verify(defaultPayload, headersFor(strings.Join(tc.tokens, " ")))
		if tc.expectedErr == nil && err != nil {
			t.Errorf("%s: failed with err %s but shouldn't have", tc.name, err)
		} else if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.expectedErr, err)
		}
	}
}

func TestWebhookAsymmetricEncodedSignatureBoundaries(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now()
	signature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	body, ok := strings.CutPrefix(signature, "v2a,")
	if !ok || len(body) != 88 {
		t.Fatalf("unexpected v2a signature %q", signature)
	}
	headersFor := func(value string) http.Header {
		return asymmetricHeaders(defaultMsgID, value, timestamp)
	}

	if err := wh.Verify(defaultPayload, headersFor(signature)); err != nil {
		t.Fatalf("expected valid signature to verify, got %s", err)
	}
	for _, token := range []string{
		"v2a," + body[:87],
		"v2a," + body + "A",
		"v2a," + body[:87] + "!",
		"v2a," + body[:10] + "\r\n" + body[10:],
		"v2a," + body[:10] + "\n" + body[10:],
		"v2a," + body[:10] + "\r\n" + body[12:],
		"v2a," + tweakBase64Padding(body),
		"v2a," + body[:86] + "A=",
		"v2a," + body + "=",
	} {
		if err := wh.Verify(defaultPayload, headersFor(token)); !errors.Is(err, standardwebhooks.ErrNoMatchingSignature) {
			t.Errorf("token %q: expected %s, got %v", token[:min(16, len(token))], standardwebhooks.ErrNoMatchingSignature, err)
		}
	}
}

func TestWebhookAsymmetricCanonicalTimestampHeaders(t *testing.T) {
	signer := asymmetricSigner(t, asymmetricSecretKey)
	wh, err := standardwebhooks.NewWebhookAsymmetric(asymmetricEndpointID, []string{asymmetricPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Unix(time.Now().Unix(), 0)
	signature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, timestamp, defaultPayload)
	headersFor := func(timestampHeader string, signatureHeader string) http.Header {
		header := http.Header{}
		header.Set(standardwebhooks.HeaderWebhookID, defaultMsgID)
		header.Set(standardwebhooks.HeaderWebhookTimestamp, timestampHeader)
		header.Set(standardwebhooks.HeaderWebhookSignature, signatureHeader)
		return header
	}
	value := fmt.Sprint(timestamp.Unix())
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
	} {
		headers := headersFor(malformed, signature)
		if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
			t.Errorf("timestamp %q: expected %s, got %v", malformed, standardwebhooks.ErrInvalidHeaders, err)
		}
		if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
			t.Errorf("timestamp %q ignoring tolerance: expected %s, got %v", malformed, standardwebhooks.ErrInvalidHeaders, err)
		}
	}

	const maxSafeTimestamp = int64(9007199254740991)
	const tooLargeTimestamp = int64(9007199254740992)
	tooLargeSignature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, time.Unix(tooLargeTimestamp, 0), defaultPayload)
	headers := headersFor(fmt.Sprint(tooLargeTimestamp), tooLargeSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
		t.Errorf("too large timestamp: expected %s, got %v", standardwebhooks.ErrInvalidHeaders, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
		t.Errorf("too large timestamp ignoring tolerance: expected %s, got %v", standardwebhooks.ErrInvalidHeaders, err)
	}

	maxSignature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, time.Unix(maxSafeTimestamp, 0), defaultPayload)
	headers = headersFor(fmt.Sprint(maxSafeTimestamp), maxSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrMessageTooNew) {
		t.Errorf("maximum timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooNew, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); err != nil {
		t.Errorf("maximum timestamp ignoring tolerance: expected nil, got %v", err)
	}

	zeroSignature := asymmetricSign(t, signer, asymmetricEndpointID, defaultMsgID, time.Unix(0, 0), defaultPayload)
	headers = headersFor("0", zeroSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrMessageTooOld) {
		t.Errorf("zero timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooOld, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); err != nil {
		t.Errorf("zero timestamp ignoring tolerance: expected nil, got %v", err)
	}
}
