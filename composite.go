package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// OpenSSH's ML-DSA key types are composites: an ML-DSA key and a classical
// key that sign together, so a signature holds while either algorithm does
// (draft-ietf-sshm-composite-sigs-01, over
// draft-ietf-lamps-pq-composite-sigs-18). In KMS a composite key is two
// keys.

// compositePrefix begins what a composite's two keys sign.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// compositeType is one composite key type.
type compositeType struct {
	// label separates the type's signatures from every other's, and is the
	// context of its ML-DSA signatures.
	label     string
	params    mldsa.Parameters
	classical string // the classical key's own SSH key type
}

// compositeTypes are the composite key types sshsig-kms signs with, by
// name. OpenSSH has had ssh-mldsa44-ed25519 since 10.6; ssh-mldsa87-p384 is
// in its development branch, not yet in a release.
var compositeTypes = map[string]compositeType{
	"ssh-mldsa44-ed25519": {"COMPSIG-MLDSA44-Ed25519-SHA512", mldsa.MLDSA44(), ssh.KeyAlgoED25519},
	"ssh-mldsa87-p384":    {"COMPSIG-MLDSA87-ECDSA-P384-SHA512", mldsa.MLDSA87(), ssh.KeyAlgoECDSA384},
}

// compositeKey is a composite public key. It implements ssh.PublicKey,
// which x/crypto/ssh doesn't for these types.
type compositeKey struct {
	name      string
	mldsa     *mldsa.PublicKey
	classical ssh.PublicKey
}

// newCompositeKey returns the composite of an ML-DSA public key and a
// classical one, if there is a key type for the pair.
func newCompositeKey(mldsaKey, classical ssh.PublicKey) (*compositeKey, error) {
	var ml *mldsa.PublicKey
	if k, ok := mldsaKey.(ssh.CryptoPublicKey); ok {
		ml, _ = k.CryptoPublicKey().(*mldsa.PublicKey)
	}
	for name, t := range compositeTypes {
		if ml != nil && ml.Parameters() == t.params && classical.Type() == t.classical {
			return &compositeKey{name, ml, classical}, nil
		}
	}
	return nil, fmt.Errorf("no composite key type has a %s key with a %s key, in that order (%s)",
		mldsaKey.Type(), classical.Type(), supportedComposites())
}

// supportedComposites describes the composite key types, for error
// messages.
func supportedComposites() string {
	var pairs []string
	for _, name := range slices.Sorted(maps.Keys(compositeTypes)) {
		t := compositeTypes[name]
		pairs = append(pairs, fmt.Sprintf("%s is %s with %s", name, t.params, t.classical))
	}
	return strings.Join(pairs, ", ")
}

// parseCompositeKey parses a composite public key in SSH's wire format:
// its name, then one string holding the ML-DSA key and, straight after it,
// the classical key.
func parseCompositeKey(blob []byte) (*compositeKey, error) {
	var w struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(blob, &w); err != nil {
		return nil, err
	}
	t, ok := compositeTypes[w.Name]
	if !ok {
		return nil, fmt.Errorf("%s is not a composite key type", w.Name)
	}
	n := t.params.PublicKeySize()
	if len(w.Key) < n {
		return nil, fmt.Errorf("%s key is too short", w.Name)
	}
	ml, err := mldsa.NewPublicKey(t.params, w.Key[:n])
	if err != nil {
		return nil, err
	}
	// An Ed25519 key is its 32 bytes, a P-384 key its uncompressed point
	// as a string. NewPublicKey and ParseUncompressedPublicKey check each.
	var classical any = ed25519.PublicKey(w.Key[n:])
	if t.classical == ssh.KeyAlgoECDSA384 {
		var point struct{ Q []byte }
		if err := ssh.Unmarshal(w.Key[n:], &point); err != nil {
			return nil, err
		}
		if classical, err = ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point.Q); err != nil {
			return nil, err
		}
	}
	pub, err := ssh.NewPublicKey(classical)
	if err != nil {
		return nil, err
	}
	return &compositeKey{w.Name, ml, pub}, nil
}

// parseCompositeKeyLine finds a composite public key in data, a public key
// file: a line of the key's type, then its wire format in base64.
func parseCompositeKeyLine(data []byte) (*compositeKey, error) {
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if _, ok := compositeTypes[fields[0]]; !ok {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, err
		}
		key, err := parseCompositeKey(blob)
		if err == nil && key.name != fields[0] {
			err = fmt.Errorf("%s line holds a %s key", fields[0], key.name)
		}
		return key, err
	}
	return nil, errors.New("no composite key found")
}

func (k *compositeKey) Type() string { return k.name }

func (k *compositeKey) Marshal() []byte {
	key := k.mldsa.Bytes()
	switch classical := k.classical.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		key = append(key, classical...)
	case *ecdsa.PublicKey:
		point, err := classical.Bytes()
		if err != nil {
			panic(err) // the key was parsed, so it is on its curve
		}
		key = append(key, ssh.Marshal(struct{ Q []byte }{point})...)
	}
	return ssh.Marshal(struct {
		Name string
		Key  []byte
	}{k.name, key})
}

// message returns what the composite's two keys sign for data.
func (k *compositeKey) message(data []byte) []byte {
	digest := sha512.Sum512(data)
	// The zero byte is the length of an application context, which SSH
	// leaves empty.
	return slices.Concat([]byte(compositePrefix), []byte(compositeTypes[k.name].label), []byte{0}, digest[:])
}

// mu returns FIPS 204's message representative μ for the ML-DSA key's
// signature of message with the type's label as its context. KMS's Sign has
// no parameter for a context, but signs a μ, which carries one.
func (k *compositeKey) mu(message []byte) []byte {
	label := compositeTypes[k.name].label
	h := sha3.NewSHAKE256()
	h.Write(sha3.SumSHAKE256(k.mldsa.Bytes(), 64)) // tr, the public key's hash
	h.Write([]byte{0, byte(len(label))})           // pure ML-DSA, then the context's length
	h.Write([]byte(label))
	h.Write(message)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu
}

// split divides a composite signature into its ML-DSA signature and its
// classical one, which follows in SSH's encoding for the classical key.
func (k *compositeKey) split(blob []byte) (mldsaSig, classicalSig []byte, err error) {
	n := compositeTypes[k.name].params.SignatureSize()
	if len(blob) < n {
		return nil, nil, fmt.Errorf("%s signature is too short", k.name)
	}
	return blob[:n], blob[n:], nil
}

// verifyMLDSA checks the ML-DSA half of a composite signature of message.
func (k *compositeKey) verifyMLDSA(message, sig []byte) error {
	return mldsa.Verify(k.mldsa, message, sig, &mldsa.Options{Context: compositeTypes[k.name].label})
}

// verifyClassical checks the classical half of a composite signature of
// message.
func (k *compositeKey) verifyClassical(message, sig []byte) error {
	return k.classical.Verify(message, &ssh.Signature{Format: k.classical.Type(), Blob: sig})
}

// Verify checks that both of the composite's keys signed data.
func (k *compositeKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != k.name || len(sig.Rest) > 0 {
		return fmt.Errorf("signature type %s for key type %s", sig.Format, k.name)
	}
	mldsaSig, classicalSig, err := k.split(sig.Blob)
	if err != nil {
		return err
	}
	message := k.message(data)
	if err := k.verifyMLDSA(message, mldsaSig); err != nil {
		return errors.New("ML-DSA signature did not verify")
	}
	if err := k.verifyClassical(message, classicalSig); err != nil {
		return fmt.Errorf("%s signature did not verify", k.classical.Type())
	}
	return nil
}
