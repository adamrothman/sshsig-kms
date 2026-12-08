package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// compositeTestKey makes a composite key of keyType and returns clients for
// its two private keys, named for error messages, and its public key.
func compositeTestKey(t *testing.T, keyType string) (mldsaKey, classical kmsKey, pub *compositeKey) {
	t.Helper()
	path := newSSHKey(t, keyType)
	mldsaClient, _ := testKMS(t, path)
	classicalClient, _ := testKMS(t, keyIDs(path)[1])
	key, err := readPublicKey(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return kmsKey{mldsaClient, "mldsa-key"}, kmsKey{classicalClient, "classical-key"}, key.(*compositeKey)
}

// OpenSSH is the reference for the composite key types, and not every
// OpenSSH has them. So this holds compositeKey to signatures OpenSSH made,
// from its own tests, wherever the tests run.
func TestCompositeVerifiesOpenSSH(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(sourceDir, "testdata", "openssh", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	message, namespace := read("signed-data"), string(read("namespace"))
	for _, name := range compositeKeys {
		t.Run(name, func(t *testing.T) {
			pub, err := readPublicKey(filepath.Join(sourceDir, "testdata", "openssh", name+".pub"))
			if err != nil {
				t.Fatal(err)
			}
			if pub.Type() != "ssh-"+name {
				t.Fatalf("key type is %s", pub.Type())
			}
			sig := unarmor(t, pub, namespace, read(name+".sig"))
			data := testData(namespace, message)
			if err := pub.Verify(data, sig); err != nil {
				t.Fatal(err)
			}

			// Each key's signature must count.
			for _, tt := range []struct {
				name  string
				index int // of a byte to change
				want  string
			}{
				{"ML-DSA signature", 0, "ML-DSA signature did not verify"},
				{"classical signature", len(sig.Blob) - 1, pub.(*compositeKey).classical.Type() + " signature did not verify"},
			} {
				blob := bytes.Clone(sig.Blob)
				blob[tt.index] ^= 1
				err := pub.Verify(data, &ssh.Signature{Format: sig.Format, Blob: blob})
				if err == nil || err.Error() != tt.want {
					t.Errorf("with a changed %s: got error %v, want %q", tt.name, err, tt.want)
				}
			}
			if err := pub.Verify(testData("other", message), sig); err == nil {
				t.Error("verified in another namespace")
			}
		})
	}
}

func TestCompositeKeyEncoding(t *testing.T) {
	for _, keyType := range compositeKeys {
		t.Run(keyType, func(t *testing.T) {
			_, _, pub := compositeTestKey(t, keyType)
			blob := pub.Marshal()
			again, err := parseCompositeKey(blob)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again.Marshal(), blob) {
				t.Error("the key changed when parsed and encoded again")
			}
			// OpenSSH's own key must survive the same.
			line, err := os.ReadFile(filepath.Join(sourceDir, "testdata", "openssh", keyType+".pub"))
			if err != nil {
				t.Fatal(err)
			}
			theirs, err := parseCompositeKeyLine(line)
			if err != nil {
				t.Fatal(err)
			}
			if got := ssh.MarshalAuthorizedKey(theirs); !bytes.HasPrefix(line, bytes.TrimSpace(got)) {
				t.Errorf("OpenSSH's key encodes as %s", got)
			}

			for name, bad := range map[string][]byte{
				"cut short":        blob[:len(blob)-1],
				"trailing byte":    append(bytes.Clone(blob), 0),
				"no classical key": ssh.Marshal(struct{ Name, Key string }{pub.Type(), string(pub.mldsa.Bytes())}),
				"unknown type":     ssh.Marshal(struct{ Name, Key string }{"ssh-mldsa65-ed25519", "key"}),
			} {
				if _, err := parseCompositeKey(bad); err == nil {
					t.Errorf("parsed a key with %s", name)
				}
			}
		})
	}
}

func TestNewCompositeKeyRefuses(t *testing.T) {
	_, mldsa44 := testKMS(t, newSSHKey(t, "mldsa-44"))
	_, mldsa65 := testKMS(t, newSSHKey(t, "mldsa-65"))
	_, ed := testKMS(t, newSSHKey(t, "ed25519"))
	_, p384 := testKMS(t, newSSHKey(t, "ecdsa-384"))
	for _, pair := range [][2]ssh.PublicKey{{ed, mldsa44}, {mldsa44, p384}, {mldsa65, ed}, {ed, ed}} {
		_, err := newCompositeKey(pair[0], pair[1])
		want := "no composite key type has a " + pair[0].Type() + " key with a " + pair[1].Type() + " key, in that order " +
			"(ssh-mldsa44-ed25519 is ML-DSA-44 with ssh-ed25519, ssh-mldsa87-p384 is ML-DSA-87 with ecdsa-sha2-nistp384)"
		if err == nil || err.Error() != want {
			t.Errorf("got error %v, want %q", err, want)
		}
	}
}

func TestKMSSignComposite(t *testing.T) {
	for _, keyType := range compositeKeys {
		t.Run(keyType, func(t *testing.T) {
			mldsaKey, classical, pub := compositeTestKey(t, keyType)
			message := []byte("message\n")
			sig, err := kmsSignComposite(context.Background(), mldsaKey, classical, pub, testData("git", message))
			if err != nil {
				t.Fatal(err)
			}
			verify(t, pub, "git", message, armor(pub, "git", sig))
		})
	}
}

func TestKMSSignCompositeRefuses(t *testing.T) {
	data := testData("git", []byte("message\n"))
	mldsaKey, classical, pub := compositeTestKey(t, "mldsa44-ed25519")
	otherMLDSA, otherClassical, _ := compositeTestKey(t, "mldsa44-ed25519")
	failing := stubKMS{err: errors.New("AccessDeniedException: not allowed")}
	p384Client, _ := testKMS(t, newSSHKey(t, "ecdsa-384"))
	p384 := kmsKey{p384Client, "p384-key"}

	const wrongKey = " did not produce a signature for the key in user.signingkey"
	for _, tt := range []struct {
		name                string
		mldsaKey, classical kmsKey
		want                string // in the error
	}{
		{"another ML-DSA key", otherMLDSA, classical, "KMS key mldsa-key" + wrongKey},
		{"another classical key", mldsaKey, otherClassical, "KMS key classical-key" + wrongKey},
		{"the keys the wrong way round", classical, mldsaKey, "neither KMS key in sshsig-kms.key can sign its half of a ssh-mldsa44-ed25519 signature: " +
			"if they are the wrong way round, put the ML-DSA key first, then the ssh-ed25519 key"},
		{"a classical key of another type", mldsaKey, p384, "local key signs RAW messages with ECDSA_SHA_384, not RAW messages with ED25519_SHA_512"},
		{"ML-DSA signature empty", kmsKey{stubKMS{}, "mldsa-key"}, classical, "KMS key mldsa-key" + wrongKey},
		{"classical signature empty", mldsaKey, kmsKey{stubKMS{}, "classical-key"}, "KMS key classical-key returned a malformed signature"},
		{"KMS error for the ML-DSA key", kmsKey{failing, "mldsa-key"}, classical, "AccessDeniedException: not allowed"},
		{"KMS error for the classical key", mldsaKey, kmsKey{failing, "classical-key"}, "AccessDeniedException: not allowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := kmsSignComposite(context.Background(), tt.mldsaKey, tt.classical, pub, data)
			if err == nil {
				t.Fatalf("got a signature of %d bytes, want an error", len(sig.Blob))
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}
