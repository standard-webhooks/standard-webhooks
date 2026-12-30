package standardwebhooks

import (
	"errors"
	"testing"
	"time"
)

func TestVerifyTimestampAtBoundaries(t *testing.T) {
	now := time.Unix(1700000000, 0)
	testCases := []struct {
		name        string
		timestamp   time.Time
		expectedErr error
	}{
		{"exactly at the old limit", now.Add(-tolerance), nil},
		{"one second too old", now.Add(-tolerance - time.Second), ErrMessageTooOld},
		{"exactly at the new limit", now.Add(tolerance), nil},
		{"one second too new", now.Add(tolerance + time.Second), ErrMessageTooNew},
		{"current time", now, nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyTimestampAt(tc.timestamp, now)
			if tc.expectedErr == nil && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected %v, got %v", tc.expectedErr, err)
			}
		})
	}
}
