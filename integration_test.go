//go:build integration

package main

import (
	"context"
	"crypto/sha512"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestKMS signs with a real KMS key of any supported key spec. It confirms
// that KMS's signatures are in the format sshsig-kms takes them to be, and
// measures KMS's latency. Run it by hand, with credentials from the
// environment:
//
//	SSHSIG_KMS_TEST_KEY=arn:aws:kms:… go test -tags integration -run '^TestKMS$' -v
//
// SSHSIG_KMS_TEST_KEY is what sshsig-kms.key would be: for a composite
// key, its ML-DSA key's ARN, a space, and its classical key's.
func TestKMS(t *testing.T) {
	keyIDs := strings.Fields(os.Getenv("SSHSIG_KMS_TEST_KEY"))
	if len(keyIDs) == 0 {
		t.Skip("set SSHSIG_KMS_TEST_KEY to the ARN of a KMS signing key")
	}
	keyID := keyIDs[0]
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client, err := newKMS(ctx, keyID, "")
	if err != nil {
		t.Fatal(err)
	}
	// The first call loads credentials and connects, as each signing does:
	// git starts sshsig-kms afresh for every signature.
	start := time.Now()
	pub, err := kmsPublicKey(ctx, client, keyID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("public key, loading credentials and connecting: %v", time.Since(start))
	sign := func(data []byte) (*ssh.Signature, error) { return kmsSign(ctx, client, keyID, pub, data) }
	if len(keyIDs) == 2 {
		classicalID := keyIDs[1]
		classicalClient, err := newKMS(ctx, classicalID, "")
		if err != nil {
			t.Fatal(err)
		}
		classical, err := kmsPublicKey(ctx, classicalClient, classicalID)
		if err != nil {
			t.Fatal(err)
		}
		composite, err := newCompositeKey(pub, classical)
		if err != nil {
			t.Fatal(err)
		}
		pub = composite
		sign = func(data []byte) (*ssh.Signature, error) {
			return kmsSignComposite(ctx, kmsKey{client, keyID}, kmsKey{classicalClient, classicalID}, composite, data)
		}
	}
	t.Logf("public key: %s", ssh.MarshalAuthorizedKey(pub))

	message := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nintegration test\n")
	digest := sha512.Sum512(message)
	data := signedData("git", digest[:])
	var sig *ssh.Signature
	var latencies []time.Duration
	for range 10 {
		start := time.Now()
		sig, err = sign(data)
		if err != nil {
			t.Fatal(err)
		}
		latencies = append(latencies, time.Since(start))
	}
	slices.Sort(latencies)
	t.Logf("%d signatures, once connected: median %v, slowest %v",
		len(latencies), latencies[len(latencies)/2], latencies[len(latencies)-1])

	verify(t, pub, "git", message, armor(pub, "git", sig))
}
