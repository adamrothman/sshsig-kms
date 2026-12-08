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
	"sync"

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

// keyTypes are the SSH key types sshsig-kms signs with one KMS key, by
// name: every kind of KMS signing key that SSH has a key type for. That
// leaves out ECC_SECG_P256K1 and SM2. compositeTypes are the key types it
// signs with two.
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
		names := slices.Sorted(maps.Keys(keyTypes))
		names = append(names, slices.Sorted(maps.Keys(compositeTypes))...)
		return keyType{}, fmt.Errorf("key type %s is not supported (%s)", name, strings.Join(names, ", "))
	}
	return kt, nil
}

// kmsKey is a KMS key to sign with, and a client to reach it.
type kmsKey struct {
	client kmsAPI
	id     string
}

// sign asks KMS to sign message with the key, as kt says, and returns the
// signature as SSH encodes it.
func (k kmsKey) sign(ctx context.Context, kt keyType, messageType types.MessageType, message []byte) ([]byte, error) {
	out, err := k.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(k.id),
		Message:          message,
		MessageType:      messageType,
		SigningAlgorithm: kt.algorithm,
	})
	if err != nil {
		return nil, err
	}
	blob, err := kt.decode(out.Signature)
	if err != nil {
		return nil, fmt.Errorf("KMS key %s returned a malformed signature: %v", k.id, err)
	}
	return blob, nil
}

// errWrongKey says that the key didn't sign for the key git asked for.
func (k kmsKey) errWrongKey() error {
	return fmt.Errorf("KMS key %s did not produce a signature for the key in user.signingkey", k.id)
}

// kmsSign asks KMS to sign data with the key keyID and returns the SSH
// signature. It fails unless the signature verifies against pub, so it
// never returns a signature by any other key.
func kmsSign(ctx context.Context, client kmsAPI, keyID string, pub ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	kt, err := lookupKeyType(pub.Type())
	if err != nil {
		return nil, err
	}
	key := kmsKey{client, keyID}
	blob, err := key.sign(ctx, kt, types.MessageTypeRaw, data)
	if err != nil {
		return nil, err
	}
	sig := &ssh.Signature{Format: cmp.Or(kt.format, pub.Type()), Blob: blob}
	if err := pub.Verify(data, sig); err != nil {
		return nil, key.errWrongKey()
	}
	return sig, nil
}

// kmsSignComposite asks KMS to sign data with the two keys of the composite
// key pub, at once, and returns the SSH signature. Like kmsSign, it fails
// unless each key's signature verifies against its half of pub.
func kmsSignComposite(ctx context.Context, mldsaKey, classicalKey kmsKey, pub *compositeKey, data []byte) (*ssh.Signature, error) {
	message := pub.message(data)
	var mldsaSig, classicalSig []byte
	var mldsaErr, classicalErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		// Any ML-DSA key signs a μ alike, whatever its parameter set.
		mldsaSig, mldsaErr = mldsaKey.sign(ctx, keyTypes[ssh.KeyAlgoMLDSA44], types.MessageTypeExternalMu, pub.mu(message))
		if mldsaErr == nil && pub.verifyMLDSA(message, mldsaSig) != nil {
			mldsaErr = mldsaKey.errWrongKey()
		}
	})
	wg.Go(func() {
		classicalSig, classicalErr = classicalKey.sign(ctx, keyTypes[pub.classical.Type()], types.MessageTypeRaw, message)
		if classicalErr == nil && pub.verifyClassical(message, classicalSig) != nil {
			classicalErr = classicalKey.errWrongKey()
		}
	})
	wg.Wait()
	// KMS refuses a key the algorithm doesn't suit, as it does both keys
	// when they are each in the other's place.
	var unsuited *types.InvalidKeyUsageException
	if errors.As(mldsaErr, &unsuited) && errors.As(classicalErr, &unsuited) {
		return nil, fmt.Errorf("neither KMS key in sshsig-kms.key can sign its half of a %s signature: "+
			"if they are the wrong way round, put the ML-DSA key first, then the %s key", pub.Type(), pub.classical.Type())
	}
	if err := cmp.Or(mldsaErr, classicalErr); err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: pub.Type(), Blob: slices.Concat(mldsaSig, classicalSig)}, nil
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
