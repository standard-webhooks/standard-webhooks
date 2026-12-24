//go:build !go1.27

package standardwebhooks

func newMlDsaVerifier(publicKeys [][]byte) (mldsaVerifierBackend, error) {
	return nil, ErrMlDsaUnsupported
}

func newMlDsaSigner(seed []byte) (mldsaSignerBackend, error) {
	return nil, ErrMlDsaUnsupported
}
