package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // the hashes in prehash
	_ "crypto/sha512"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"golang.org/x/crypto/ssh"
)

// localKMS stands in for KMS with a local private key, and answers as KMS
// does: an ECDSA signature DER-encoded, any other as its bytes. Tests use
// it, and so does newKMS in a fakekms build; release builds never reach it.
type localKMS struct {
	key     crypto.Signer
	spec    types.KeySpec
	keyType keyType
}

// prehash is the hash KMS applies to a raw message before signing it.
// Ed25519 and ML-DSA sign the message itself.
var prehash = map[types.SigningAlgorithmSpec]crypto.Hash{
	types.SigningAlgorithmSpecEcdsaSha256:          crypto.SHA256,
	types.SigningAlgorithmSpecEcdsaSha384:          crypto.SHA384,
	types.SigningAlgorithmSpecEcdsaSha512:          crypto.SHA512,
	types.SigningAlgorithmSpecRsassaPkcs1V15Sha512: crypto.SHA512,
}

// loadLocalKMS reads an unencrypted private key file to sign with: in
// OpenSSH's format or, for an ML-DSA key, which OpenSSH's format doesn't
// cover, PKCS #8.
func loadLocalKMS(path string) (localKMS, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return localKMS{}, err
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return localKMS{}, fmt.Errorf("%s: %v", path, err)
	}
	// Every supported key comes back as a pointer to its package's
	// PrivateKey, which is a crypto.Signer.
	key, ok := raw.(crypto.Signer)
	if !ok {
		return localKMS{}, fmt.Errorf("%s: unsupported private key %T", path, raw)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return localKMS{}, err
	}
	kt, err := lookupKeyType(pub.Type())
	if err != nil {
		return localKMS{}, err
	}
	spec := kt.specs[0]
	if k, ok := key.Public().(*rsa.PublicKey); ok {
		spec = types.KeySpec(fmt.Sprintf("RSA_%d", k.N.BitLen()))
	}
	return localKMS{key: key, spec: spec, keyType: kt}, nil
}

// connectLocal is a connectFunc for localKMS: keyID names a private key
// file, and profile is ignored.
func connectLocal(_ context.Context, keyID, _ string) (kmsAPI, error) {
	l, err := loadLocalKMS(keyID)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (l localKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	// An ML-DSA key also signs a μ, the hash it would make of a message.
	mu := in.MessageType == types.MessageTypeExternalMu && in.SigningAlgorithm == types.SigningAlgorithmSpecMlDsaShake256
	if in.SigningAlgorithm != l.keyType.algorithm || in.MessageType != types.MessageTypeRaw && !mu {
		// KMS's error for an algorithm that doesn't suit the key.
		return nil, &types.InvalidKeyUsageException{Message: aws.String(fmt.Sprintf(
			"local key signs %s messages with %s, not %s messages with %s",
			types.MessageTypeRaw, l.keyType.algorithm, in.MessageType, in.SigningAlgorithm))}
	}
	message, hash := in.Message, prehash[in.SigningAlgorithm]
	if hash != 0 {
		h := hash.New()
		h.Write(in.Message)
		message = h.Sum(nil)
	}
	if mu {
		hash = crypto.MLDSAMu
	}
	sig, err := l.key.Sign(rand.Reader, message, hash)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: in.KeyId, Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}

func (l localKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(l.key.Public())
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{
		KeyId:             in.KeyId,
		KeySpec:           l.spec,
		KeyUsage:          types.KeyUsageTypeSignVerify,
		PublicKey:         der,
		SigningAlgorithms: []types.SigningAlgorithmSpec{l.keyType.algorithm},
	}, nil
}
