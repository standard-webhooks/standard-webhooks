package standardwebhooks_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"
)

var defaultMsgID = "msg_p5jXN8AQM9LWM0D4loKWxJek"
var defaultPayload = []byte(`{"test": 2432232314}`)
var defaultSecret = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
var tolerance time.Duration = 5 * time.Minute

type testPayload struct {
	id        string
	timestamp time.Time
	header    http.Header
	secret    string
	payload   []byte
	signature string
}

func newTestPayload(timestamp time.Time) *testPayload {
	tp := &testPayload{}
	tp.id = defaultMsgID
	tp.timestamp = timestamp

	tp.payload = defaultPayload
	tp.secret = defaultSecret

	wh, _ := standardwebhooks.NewWebhook(tp.secret)
	tp.signature, _ = wh.Sign(tp.id, tp.timestamp, tp.payload)

	tp.header = http.Header{}
	tp.header.Set(standardwebhooks.HeaderWebhookID, tp.id)
	tp.header.Set(standardwebhooks.HeaderWebhookSignature, tp.signature)
	tp.header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(tp.timestamp.Unix()))

	return tp
}

func TestWebhook(t *testing.T) {

	testCases := []struct {
		name               string
		testPayload        *testPayload
		modifyPayload      func(*testPayload)
		noEnforceTimestamp bool
		expectedErr        bool
	}{
		{
			name:        "valid signature is valid",
			testPayload: newTestPayload(time.Now()),
			expectedErr: false,
		},
		{
			name:        "missing id returns error",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Del("webhook-id")
			},
			expectedErr: true,
		},
		{
			name:        "missing timestamp returns error",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Del("webhook-timestamp")
			},
			expectedErr: true,
		},
		{
			name:        "missing signature returns error",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Del("webhook-signature")
			},
			expectedErr: true,
		},
		{
			name:        "invalid signature is invalid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=")
			},
			expectedErr: true,
		},
		{
			name:        "partial signature is invalid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", "v1,")
			},
			expectedErr: true,
		},
		{
			name:        "old timestamp fails",
			testPayload: newTestPayload(time.Now().Add(tolerance * -1)),
			expectedErr: true,
		},
		{
			name:        "new timestamp fails",
			testPayload: newTestPayload(time.Now().Add(tolerance + time.Second)),
			expectedErr: true,
		},
		{
			name:        "valid multi sig is valid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				sigs := []string{
					"v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
					"v2,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
					tp.header.Get("webhook-signature"), // valid signature
					"v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
				}
				tp.header.Set("webhook-signature", strings.Join(sigs, " "))
			},
			expectedErr: false,
		},
		{
			name:        "entry without a comma followed by a valid signature is valid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", "v1 "+tp.header.Get("webhook-signature"))
			},
			expectedErr: false,
		},
		{
			name:        "malformed entry followed by a valid signature is valid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", ",,, v1,not,base64  "+tp.header.Get("webhook-signature"))
			},
			expectedErr: false,
		},
		{
			name:        "valid signature with another version is invalid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", strings.Replace(tp.header.Get("webhook-signature"), "v1,", "v2,", 1))
			},
			expectedErr: true,
		},
		{
			name:        "valid signature with trailing data is invalid",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-signature", tp.header.Get("webhook-signature")+",extra")
			},
			expectedErr: true,
		},
		{
			name:               "old timestamp passes when ignoring tolerance",
			testPayload:        newTestPayload(time.Now().Add(tolerance * -1)),
			noEnforceTimestamp: true,
			expectedErr:        false,
		},
		{
			name:               "new timestamp passes when ignoring tolerance",
			testPayload:        newTestPayload(time.Now().Add(tolerance * 1)),
			noEnforceTimestamp: true,
			expectedErr:        false,
		},
		{
			name:               "valid timestamp passes when ignoring tolerance",
			testPayload:        newTestPayload(time.Now()),
			noEnforceTimestamp: true,
			expectedErr:        false,
		},
		{
			name:        "invalid timestamp fails when ignoring tolerance",
			testPayload: newTestPayload(time.Now()),
			modifyPayload: func(tp *testPayload) {
				tp.header.Set("webhook-timestamp", fmt.Sprint(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()))
			},
			noEnforceTimestamp: true,
			expectedErr:        true,
		},
	}

	for _, tc := range testCases {
		if tc.modifyPayload != nil {
			tc.modifyPayload(tc.testPayload)
		}

		wh, err := standardwebhooks.NewWebhook(tc.testPayload.secret)
		if err != nil {
			t.Error(err)
			continue
		}
		if tc.noEnforceTimestamp {
			err = wh.VerifyIgnoringTimestamp(tc.testPayload.payload, tc.testPayload.header)
		} else {
			err = wh.Verify(tc.testPayload.payload, tc.testPayload.header)
		}
		if err != nil && !tc.expectedErr {
			t.Errorf("%s: failed with err %s but shouldn't have", tc.name, err.Error())
		} else if err == nil && tc.expectedErr {
			t.Errorf("%s: didn't error but should have", tc.name)
		}
	}
}

func TestWebhookPrefix(t *testing.T) {
	tp := newTestPayload(time.Now())

	wh, err := standardwebhooks.NewWebhook(tp.secret)
	if err != nil {
		t.Fatal(err)
	}

	err = wh.Verify(tp.payload, tp.header)
	if err != nil {
		t.Fatal(err)
	}

	wh, err = standardwebhooks.NewWebhook(fmt.Sprintf("whsec_%s", tp.secret))
	if err != nil {
		t.Fatal(err)
	}

	err = wh.Verify(tp.payload, tp.header)
	if err != nil {
		t.Fatal(err)
	}
}

func TestWebhookSign(t *testing.T) {
	key := "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	msgID := "msg_p5jXN8AQM9LWM0D4loKWxJek"
	timestamp := time.Unix(1614265330, 0)
	payload := []byte(`{"test": 2432232314}`)
	expected := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="

	wh, err := standardwebhooks.NewWebhook(key)
	if err != nil {
		t.Fatal(err)
	}

	signature, err := wh.Sign(msgID, timestamp, payload)
	if err != nil {
		t.Fatal(err)
	}

	if signature != expected {
		t.Fatalf("signature %s != expected signature %s", signature, expected)
	}

}

func TestWebhookNoEmptySecrets(t *testing.T) {
	_, err := standardwebhooks.NewWebhook("")
	if err == nil {
		t.Fatal("Expected error")
	}
}

func TestWebhookNoEmptyPrefixedSecrets(t *testing.T) {
	_, err := standardwebhooks.NewWebhook("whsec_")
	if err == nil {
		t.Fatal("Expected error")
	}
}

func TestWebhookNewRawNoEmptyPrefixedSecrets(t *testing.T) {
	_, err := standardwebhooks.NewWebhookRaw([]byte(""))
	if err == nil {
		t.Fatal("Expected error")
	}
}

func TestChallengeResponse(t *testing.T) {
	challenge := "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="
	expected := "v1,2WoO4Z1kjgoudcvk4PX/8LDD6FNJDEUHMtYqZpNx/FA="

	wh, err := standardwebhooks.NewWebhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}

	response := wh.EndpointVerificationResponse(challenge)
	if response != expected {
		t.Fatalf("challenge response %s != expected challenge response %s", response, expected)
	}
}

func TestVerifyChallengeResponse(t *testing.T) {
	challenge := "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="
	header := "v1,2WoO4Z1kjgoudcvk4PX/8LDD6FNJDEUHMtYqZpNx/FA="

	wh, err := standardwebhooks.NewWebhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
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
}

// tweakBase64Padding flips the lowest padding bit of a padded base64 string.
func tweakBase64Padding(value string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	index := len(value) - 1
	for index >= 0 && value[index] == '=' {
		index--
	}
	if index < 0 {
		panic("no base64 data")
	}
	position := strings.IndexByte(alphabet, value[index])
	if position < 0 {
		panic("invalid base64 data")
	}
	return value[:index] + string(alphabet[position^1]) + value[index+1:]
}

func TestWebhookSignatureHeaderLimits(t *testing.T) {
	wh, err := standardwebhooks.NewWebhook("whsec_" + defaultSecret)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now()
	signature, err := wh.Sign(defaultMsgID, timestamp, defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	headersFor := func(value string) http.Header {
		header := http.Header{}
		header.Set(standardwebhooks.HeaderWebhookID, defaultMsgID)
		header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(timestamp.Unix()))
		header.Set(standardwebhooks.HeaderWebhookSignature, value)
		return header
	}

	fillerLength := 32768 - len(signature) - 1
	atLimit := signature + " v1," + strings.Repeat("A", fillerLength-3)
	if len(atLimit) != 32768 {
		t.Fatalf("header length %d != 32768", len(atLimit))
	}
	if err := wh.Verify(defaultPayload, headersFor(atLimit)); err != nil {
		t.Fatalf("expected a 32768 byte header to verify, got %s", err)
	}
	if err := wh.Verify(defaultPayload, headersFor(atLimit+"A")); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a 32769 byte header, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	multibyte := signature + " v1," + strings.Repeat("é", 16400)
	if len(multibyte) <= 32768 || utf8.RuneCountInString(multibyte) >= 32768 {
		t.Fatalf("unexpected multibyte header length: %d bytes, %d runes", len(multibyte), utf8.RuneCountInString(multibyte))
	}
	if err := wh.Verify(defaultPayload, headersFor(multibyte)); !errors.Is(err, standardwebhooks.ErrSignatureHeaderTooLarge) {
		t.Fatalf("expected %s for a multibyte header over 32768 bytes, got %v", standardwebhooks.ErrSignatureHeaderTooLarge, err)
	}

	accepted := signature
	for i := 0; i < 31; i++ {
		accepted += " v1,AAAA"
	}
	if err := wh.Verify(defaultPayload, headersFor(accepted)); err != nil {
		t.Fatalf("expected 32 tokens to verify, got %s", err)
	}
	rejected := signature
	for i := 0; i < 32; i++ {
		rejected += " v1,AAAA"
	}
	if err := wh.Verify(defaultPayload, headersFor(rejected)); !errors.Is(err, standardwebhooks.ErrTooManySignatures) {
		t.Fatalf("expected %s for 33 tokens, got %v", standardwebhooks.ErrTooManySignatures, err)
	}
}

func TestWebhookSignatureCandidates(t *testing.T) {
	wh, err := standardwebhooks.NewWebhook("whsec_" + defaultSecret)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now()
	signature, err := wh.Sign(defaultMsgID, timestamp, defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	headersFor := func(value string) http.Header {
		header := http.Header{}
		header.Set(standardwebhooks.HeaderWebhookID, defaultMsgID)
		header.Set(standardwebhooks.HeaderWebhookTimestamp, fmt.Sprint(timestamp.Unix()))
		header.Set(standardwebhooks.HeaderWebhookSignature, value)
		return header
	}
	repeat := func(token string, count int) []string {
		tokens := make([]string, count)
		for i := range tokens {
			tokens[i] = token
		}
		return tokens
	}
	bogus := "v1,AAAA"
	testCases := []struct {
		name        string
		tokens      []string
		expectedErr error
	}{
		{"seven malformed v1 candidates then valid", append(repeat(bogus, 7), signature), nil},
		{"eight malformed v1 candidates consume valid", append(repeat(bogus, 8), signature), standardwebhooks.ErrNoMatchingSignature},
		{"malformed v1 token with prefix counts", append(repeat(bogus, 7), "v1,not-base64!", signature), standardwebhooks.ErrNoMatchingSignature},
		{"nonmatching version tokens do not consume v1 candidates", append(repeat("v2a,AAAA", 8), signature), nil},
		{"tokens without v1 prefix do not consume candidates", append(repeat("v1", 8), signature), nil},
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

func TestWebhookCanonicalTimestampHeaders(t *testing.T) {
	wh, err := standardwebhooks.NewWebhook("whsec_" + defaultSecret)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Unix(time.Now().Unix(), 0)
	signature, err := wh.Sign(defaultMsgID, timestamp, defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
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
	tooLargeSignature, err := wh.Sign(defaultMsgID, time.Unix(tooLargeTimestamp, 0), defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	headers := headersFor(fmt.Sprint(tooLargeTimestamp), tooLargeSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
		t.Errorf("too large timestamp: expected %s, got %v", standardwebhooks.ErrInvalidHeaders, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrInvalidHeaders) {
		t.Errorf("too large timestamp ignoring tolerance: expected %s, got %v", standardwebhooks.ErrInvalidHeaders, err)
	}

	maxSignature, err := wh.Sign(defaultMsgID, time.Unix(maxSafeTimestamp, 0), defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	headers = headersFor(fmt.Sprint(maxSafeTimestamp), maxSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrMessageTooNew) {
		t.Errorf("maximum timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooNew, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); err != nil {
		t.Errorf("maximum timestamp ignoring tolerance: expected nil, got %v", err)
	}

	zeroSignature, err := wh.Sign(defaultMsgID, time.Unix(0, 0), defaultPayload)
	if err != nil {
		t.Fatal(err)
	}
	headers = headersFor("0", zeroSignature)
	if err := wh.Verify(defaultPayload, headers); !errors.Is(err, standardwebhooks.ErrMessageTooOld) {
		t.Errorf("zero timestamp: expected %s, got %v", standardwebhooks.ErrMessageTooOld, err)
	}
	if err := wh.VerifyIgnoringTimestamp(defaultPayload, headers); err != nil {
		t.Errorf("zero timestamp ignoring tolerance: expected nil, got %v", err)
	}
}
