//go:build go1.27

package standardwebhooks

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

var mldsaOptions = &mldsa.Options{Context: mldsaContext}

type goMlDsaVerifier struct {
	publicKeys []*mldsa.PublicKey
}

func newMlDsaVerifier(publicKeys [][]byte) (mldsaVerifierBackend, error) {
	keys := make([]*mldsa.PublicKey, 0, len(publicKeys))
	for _, publicKey := range publicKeys {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
		if err != nil {
			return nil, fmt.Errorf("unable to create webhook, err: %w", errors.Join(err, ErrInvalidPublicKey))
		}
		keys = append(keys, key)
	}
	return &goMlDsaVerifier{publicKeys: keys}, nil
}

func (v *goMlDsaVerifier) verify(content []byte, signature []byte) bool {
	for _, publicKey := range v.publicKeys {
		if mldsa.Verify(publicKey, content, signature, mldsaOptions) == nil {
			return true
		}
	}
	return false
}

type goMlDsaSigner struct {
	privateKey     *mldsa.PrivateKey
	publicKeyBytes []byte
}

func newMlDsaSigner(seed []byte) (mldsaSignerBackend, error) {
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("unable to create signer, err: %w", errors.Join(err, ErrInvalidSecretKey))
	}
	return &goMlDsaSigner{
		privateKey:     privateKey,
		publicKeyBytes: privateKey.PublicKey().Bytes(),
	}, nil
}

func (s *goMlDsaSigner) sign(content []byte) ([]byte, error) {
	return s.privateKey.Sign(nil, content, mldsaOptions)
}

func (s *goMlDsaSigner) publicKey() []byte {
	return s.publicKeyBytes
}
