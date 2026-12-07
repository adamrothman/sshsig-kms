package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"
)

// kmsAPI is the part of the KMS client sshsig-kms uses.
type kmsAPI interface {
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
}

// connectFunc returns a KMS client for the key keyID, with credentials from
// the AWS profile, or the SDK's default chain if profile is "".
type connectFunc func(ctx context.Context, keyID, profile string) (kmsAPI, error)

// keyType says how KMS signs for one SSH key type.
type keyType struct {
	// specs are the KMS key specs whose keys have this SSH key type.
	specs     []types.KeySpec
	algorithm types.SigningAlgorithmSpec
	// format names the SSH signature's algorithm, where that isn't the key
	// type's own name.
	format string
	// decode turns the signature KMS returns into an SSH signature blob.
	decode func(kmsSig []byte) ([]byte, error)
}

// keyTypes are the SSH key types sshsig-kms signs with, by name: every kind
// of KMS signing key that SSH has a key type for. That leaves out
// ECC_SECG_P256K1 and SM2.
var keyTypes = map[string]keyType{
	ssh.KeyAlgoED25519: {
		specs:     []types.KeySpec{types.KeySpecEccNistEdwards25519},
		algorithm: types.SigningAlgorithmSpecEd25519Sha512, // PureEdDSA over the message
		decode:    decodeEd25519,
	},
	// SSH fixes each curve's hash (RFC 5656), and KMS offers each curve the
	// same one.
	ssh.KeyAlgoECDSA256: {
		specs:     []types.KeySpec{types.KeySpecEccNistP256},
		algorithm: types.SigningAlgorithmSpecEcdsaSha256,
		decode:    decodeECDSA,
	},
	ssh.KeyAlgoECDSA384: {
		specs:     []types.KeySpec{types.KeySpecEccNistP384},
		algorithm: types.SigningAlgorithmSpecEcdsaSha384,
		decode:    decodeECDSA,
	},
	ssh.KeyAlgoECDSA521: {
		specs:     []types.KeySpec{types.KeySpecEccNistP521},
		algorithm: types.SigningAlgorithmSpecEcdsaSha512,
		decode:    decodeECDSA,
	},
	// SSH has one RSA key type, whatever the key's size, and names the hash
	// in the signature. ssh-keygen signs with rsa-sha2-512 (RFC 8332), which
	// is PKCS #1 v1.5; SSH has no PSS.
	ssh.KeyAlgoRSA: {
		specs:     []types.KeySpec{types.KeySpecRsa2048, types.KeySpecRsa3072, types.KeySpecRsa4096},
		algorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
		format:    ssh.KeyAlgoRSASHA512,
		decode:    decodeRaw,
	},
	// draft-sfluhrer-ssh-mldsa: pure ML-DSA over the message, with an empty
	// context, which is how KMS signs a raw message.
	ssh.KeyAlgoMLDSA44: {
		specs:     []types.KeySpec{types.KeySpecMlDsa44},
		algorithm: types.SigningAlgorithmSpecMlDsaShake256,
		decode:    decodeRaw,
	},
	ssh.KeyAlgoMLDSA65: {
		specs:     []types.KeySpec{types.KeySpecMlDsa65},
		algorithm: types.SigningAlgorithmSpecMlDsaShake256,
		decode:    decodeRaw,
	},
	ssh.KeyAlgoMLDSA87: {
		specs:     []types.KeySpec{types.KeySpecMlDsa87},
		algorithm: types.SigningAlgorithmSpecMlDsaShake256,
		decode:    decodeRaw,
	},
}

// lookupKeyType returns how to sign for the SSH key type name.
func lookupKeyType(name string) (keyType, error) {
	kt, ok := keyTypes[name]
	if !ok {
		return keyType{}, fmt.Errorf("key type %s is not supported (%s)",
			name, strings.Join(slices.Sorted(maps.Keys(keyTypes)), ", "))
	}
	return kt, nil
}

// kmsSign asks KMS to sign data with the key keyID and returns the SSH
// signature. It fails unless the signature verifies against pub, so it
// never returns a signature by any other key.
func kmsSign(ctx context.Context, client kmsAPI, keyID string, pub ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	kt, err := lookupKeyType(pub.Type())
	if err != nil {
		return nil, err
	}
	out, err := client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(keyID),
		Message:          data,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: kt.algorithm,
	})
	if err != nil {
		return nil, err
	}
	blob, err := kt.decode(out.Signature)
	if err != nil {
		return nil, fmt.Errorf("KMS key %s returned a malformed signature: %v", keyID, err)
	}
	sig := &ssh.Signature{Format: cmp.Or(kt.format, pub.Type()), Blob: blob}
	if err := pub.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("KMS key %s did not produce a signature for the key in user.signingkey", keyID)
	}
	return sig, nil
}

// decodeEd25519 checks an Ed25519 signature from KMS. KMS returns the 64
// bytes of the signature, which are also SSH's encoding of it.
func decodeEd25519(sig []byte) ([]byte, error) {
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature is %d bytes, not %d", len(sig), ed25519.SignatureSize)
	}
	return sig, nil
}

// decodeRaw passes on an RSA or ML-DSA signature, which KMS returns as SSH
// encodes it. Its length depends on the key's size, so one of the wrong
// length is a signature by another key, which verifying it reports.
func decodeRaw(sig []byte) ([]byte, error) {
	return sig, nil
}

// decodeECDSA converts an ECDSA signature from KMS, DER-encoded (r, s),
// to SSH's encoding: r and s as mpints.
func decodeECDSA(der []byte) ([]byte, error) {
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &rs)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after the DER signature")
	}
	if rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
		return nil, errors.New("r and s must be positive")
	}
	return ssh.Marshal(rs), nil
}

// supportedSpecs lists the KMS key specs sshsig-kms signs with.
func supportedSpecs() []string {
	var specs []string
	for _, kt := range keyTypes {
		for _, spec := range kt.specs {
			specs = append(specs, string(spec))
		}
	}
	slices.Sort(specs)
	return specs
}

// kmsPublicKey returns the public half of the KMS key keyID as an SSH
// public key. The key must be for signing, with a supported key spec.
func kmsPublicKey(ctx context.Context, client kmsAPI, keyID string) (ssh.PublicKey, error) {
	out, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, err
	}
	if out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("KMS key %s has key usage %s, not %s", keyID, out.KeyUsage, types.KeyUsageTypeSignVerify)
	}
	if !slices.Contains(supportedSpecs(), string(out.KeySpec)) {
		return nil, fmt.Errorf("KMS key %s has key spec %s, which is not supported (%s)",
			keyID, out.KeySpec, strings.Join(supportedSpecs(), ", "))
	}
	// KMS returns a DER SubjectPublicKeyInfo.
	key, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("KMS key %s: %v", keyID, err)
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("KMS key %s: %v", keyID, err)
	}
	return pub, nil
}
