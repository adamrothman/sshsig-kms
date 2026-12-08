package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedDataLength(t *testing.T) {
	// The design counts on 95 bytes for the namespace "git", far under
	// KMS's 4,096-byte limit for raw messages.
	digest := sha512.Sum512([]byte("message"))
	if n := len(signedData("git", digest[:])); n != 95 {
		t.Errorf("signed data is %d bytes, want 95", n)
	}
}

// Ed25519 and RSA (PKCS #1 v1.5) signatures are deterministic, so a
// signature by the same key over the same message must match ssh-keygen's
// byte for byte.
func TestArmorMatchesSSHKeygen(t *testing.T) {
	message := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\ncommit message\n")

	// With an Ed25519 key and the namespace "git" the base64 is 232
	// characters. A 40-character namespace makes it exactly 280, four full
	// lines; 41 spills onto a fifth.
	for _, tt := range []struct{ name, keyType, namespace string }{
		{"git", "ed25519", "git"},
		{"file", "ed25519", "file"},
		{"ends on a full line", "ed25519", strings.Repeat("n", 40)},
		{"one past a full line", "ed25519", strings.Repeat("n", 41)},
		{"RSA", "rsa", "git"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keyPath := newSSHKey(t, tt.keyType)
			msgPath := filepath.Join(t.TempDir(), "message")
			writeFile(t, msgPath, message)
			cmd := exec.Command("ssh-keygen", "-Y", "sign", "-n", tt.namespace, "-f", keyPath, msgPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
			}
			want, err := os.ReadFile(msgPath + ".sig")
			if err != nil {
				t.Fatal(err)
			}

			client, pub := testKMS(t, keyPath)
			sig, err := kmsSign(context.Background(), client, "test-key", pub, testData(tt.namespace, message))
			if err != nil {
				t.Fatal(err)
			}
			if got := armor(pub, tt.namespace, sig); !bytes.Equal(got, want) {
				t.Errorf("armor differs from ssh-keygen\ngot:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
