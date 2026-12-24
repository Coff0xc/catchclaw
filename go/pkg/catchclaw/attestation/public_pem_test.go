package attestation

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestParsePublicPEMRequiresOneNamedPublicKey(t *testing.T) {
	key := ed25519.PublicKey(bytes.Repeat([]byte{9}, ed25519.PublicKeySize))
	expected := KeyID(key)
	valid := PublicPEM(key, expected, "test-reader")
	result, err := ParsePublicPEM(valid)
	if err != nil || result.KeyID != expected || result.Principal != "test-reader" || !bytes.Equal(result.Public, key) {
		t.Fatal("round trip")
	}
	for _, invalid := range [][]byte{
		nil, []byte("not a public document"), append(bytes.Clone(valid), valid...), append([]byte("extra\n"), valid...),
		PublicPEM(key, "unrelated", "test-reader"), PublicPEM(key, "", "test-reader"), PublicPEM(key, expected),
		bytes.ReplaceAll(valid, []byte("PUBLIC KEY"), []byte("CERTIFICATE")),
	} {
		if _, err := ParsePublicPEM(invalid); !errors.Is(err, ErrKey) {
			t.Fatal("accepted an invalid public identity")
		}
	}
}
