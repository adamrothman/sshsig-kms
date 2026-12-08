package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The keys the tests sign with, as newSSHKey names them: one for every KMS
// key spec sshsig-kms supports, and one for every composite of two.
// Every OpenSSH verifies signatures by the first group. None has key types
// for plain ML-DSA keys, the second, and only recent ones have the
// composites.
var (
	opensshKeys   = []string{"ed25519", "ecdsa-256", "ecdsa-384", "ecdsa-521", "rsa-2048", "rsa-3072", "rsa-4096"}
	mldsaKeys     = []string{"mldsa-44", "mldsa-65", "mldsa-87"}
	compositeKeys = []string{"mldsa44-ed25519", "mldsa87-p384"}
	singleKeys    = slices.Concat(opensshKeys, mldsaKeys)
	allKeys       = slices.Concat(singleKeys, compositeKeys)
)

// newSSHKey generates an unencrypted key pair and returns the private key's
// path; the public key is at that path plus ".pub". keyType is an
// ssh-keygen -t type or "mldsa", then "-" and a size unless ssh-keygen's
// default will do. Or it names a composite key, which is two private keys:
// keyIDs gives the paths of both.
func newSSHKey(t *testing.T, keyType string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "id_"+keyType)
	composite, ok := compositeTypes["ssh-"+keyType]
	if !ok {
		writeKey(t, path, keyType)
		return path
	}
	writeKey(t, path, "mldsa-"+strings.TrimPrefix(composite.params.String(), "ML-DSA-"))
	writeKey(t, path+".classical", map[string]string{
		ssh.KeyAlgoED25519:  "ed25519",
		ssh.KeyAlgoECDSA384: "ecdsa-384",
	}[composite.classical])
	_, mldsaKey := testKMS(t, path)
	_, classical := testKMS(t, path+".classical")
	pub, err := newCompositeKey(mldsaKey, classical)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path+".pub", ssh.MarshalAuthorizedKey(pub))
	return path
}

// keyIDs returns what stands for KMS key ARNs for the key newSSHKey made at
// path: the path or, for a composite key, the paths of its ML-DSA private
// key and then its classical one. Joined by a space, they are the key's
// sshsig-kms.key.
func keyIDs(path string) []string {
	if _, err := os.Stat(path + ".classical"); err != nil {
		return []string{path}
	}
	return []string{path, path + ".classical"}
}

// writeKey generates a key pair of one key, as newSSHKey describes, at
// path.
func writeKey(t *testing.T, path, keyType string) {
	t.Helper()
	kind, size, _ := strings.Cut(keyType, "-")
	if kind == "mldsa" {
		writeMLDSAKey(t, path, size)
		return
	}
	args := []string{"-q", "-t", kind, "-N", "", "-C", "test", "-f", path}
	if size != "" {
		args = append(args, "-b", size)
	}
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
}

// writeMLDSAKey generates an ML-DSA key pair of the parameter set size
// ("44", "65" or "87") and writes it as ssh-keygen would. OpenSSH has no
// format for an ML-DSA private key, so that file is PKCS #8.
func writeMLDSAKey(t *testing.T, path, size string) {
	t.Helper()
	params := map[string]mldsa.Parameters{"44": mldsa.MLDSA44(), "65": mldsa.MLDSA65(), "87": mldsa.MLDSA87()}
	key, err := mldsa.GenerateKey(params[size])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	writeFile(t, path+".pub", ssh.MarshalAuthorizedKey(pub))
}

// securityKey returns the public key of a FIDO security key, a key type
// sshsig-kms can't sign with, and the path of a file holding it.
func securityKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, make([]byte, ed25519.PublicKeySize), "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519_sk.pub")
	writeFile(t, path, ssh.MarshalAuthorizedKey(pub))
	return pub, path
}

// writeFile writes data to path, failing the test if it can't.
func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// testKMS returns a localKMS signing with the private key at keyPath, and
// that key's public half.
func testKMS(t *testing.T, keyPath string) (localKMS, ssh.PublicKey) {
	t.Helper()
	l, err := loadLocalKMS(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(l.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return l, pub
}

// sshKeygenVerify checks with ssh-keygen -Y verify that sig, an armored
// signature, is pub's signature of message in namespace.
func sshKeygenVerify(t *testing.T, pub ssh.PublicKey, namespace string, message, sig []byte) {
	t.Helper()
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed_signers")
	sigFile := filepath.Join(dir, "message.sig")
	writeFile(t, allowed, fmt.Appendf(nil, "test namespaces=%q %s", namespace, ssh.MarshalAuthorizedKey(pub)))
	writeFile(t, sigFile, sig)
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "test", "-n", namespace, "-s", sigFile)
	cmd.Stdin = bytes.NewReader(message)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
}

// opensshKeyTypes lists the key types of the OpenSSH on PATH.
var opensshKeyTypes = sync.OnceValue(func() []string {
	out, _ := exec.Command("ssh", "-Q", "key").Output()
	return strings.Fields(string(out))
})

// verify checks that sig, an armored signature, is pub's signature of
// message in namespace: with ssh-keygen if it has pub's key type, as it
// must unless that's an ML-DSA one, and otherwise with goVerify.
func verify(t *testing.T, pub ssh.PublicKey, namespace string, message, sig []byte) {
	t.Helper()
	if !strings.Contains(pub.Type(), "mldsa") || slices.Contains(opensshKeyTypes(), pub.Type()) {
		sshKeygenVerify(t, pub, namespace, message, sig)
	} else {
		goVerify(t, pub, namespace, message, sig)
	}
}

// goVerify does for an ML-DSA key what sshKeygenVerify does for the others.
// It checks the signature in sig with crypto/mldsa or, for a composite key,
// with the key's own Verify, which TestCompositeVerifiesOpenSSH holds to
// signatures OpenSSH made.
func goVerify(t *testing.T, pub ssh.PublicKey, namespace string, message, sig []byte) {
	t.Helper()
	signature := unarmor(t, pub, namespace, sig)
	data := testData(namespace, message)
	if key, ok := pub.(ssh.CryptoPublicKey); ok {
		if err := mldsa.Verify(key.CryptoPublicKey().(*mldsa.PublicKey), data, signature.Blob, nil); err != nil {
			t.Fatal(err)
		}
	} else if err := pub.Verify(data, signature); err != nil {
		t.Fatal(err)
	}
}

// unarmor decodes sig, an armored signature, field by field as
// PROTOCOL.sshsig lays it out, checks that the fields are those of a
// signature by pub in namespace, and returns the signature inside.
func unarmor(t *testing.T, pub ssh.PublicKey, namespace string, sig []byte) *ssh.Signature {
	t.Helper()
	block, rest := pem.Decode(sig)
	if block == nil || block.Type != "SSH SIGNATURE" || len(rest) > 0 {
		t.Fatalf("not an armored SSH signature:\n%s", sig)
	}
	blob, ok := bytes.CutPrefix(block.Bytes, []byte("SSHSIG"))
	if !ok {
		t.Fatal("the signature doesn't begin SSHSIG")
	}
	var fields struct {
		Version                      uint32
		PublicKey                    []byte
		Namespace, Reserved, HashAlg string
		Signature                    []byte
	}
	if err := ssh.Unmarshal(blob, &fields); err != nil {
		t.Fatal(err)
	}
	if fields.Version != 1 || !bytes.Equal(fields.PublicKey, pub.Marshal()) ||
		fields.Namespace != namespace || fields.Reserved != "" || fields.HashAlg != "sha512" {
		t.Fatalf("signature fields are %+v", fields)
	}
	var signature struct {
		Format string
		Blob   []byte
	}
	if err := ssh.Unmarshal(fields.Signature, &signature); err != nil {
		t.Fatal(err)
	}
	if signature.Format != pub.Type() {
		t.Fatalf("signature format is %s, want %s", signature.Format, pub.Type())
	}
	return &ssh.Signature{Format: signature.Format, Blob: signature.Blob}
}

// isolateGit gives git an empty global config of its own and no system
// config, so the developer's git config can't affect the test, and moves
// the test to an empty directory outside any repository. It returns the
// global config file's path.
func isolateGit(t *testing.T) string {
	t.Helper()
	// git exports GIT_DIR and the like to hooks and to `git rebase -x`
	// commands, and passes git -c settings on, so a test run can start with
	// them set. Clear every one git lists as repository-local.
	for _, name := range strings.Fields(runGit(t, ".", "rev-parse", "--local-env-vars")) {
		t.Setenv(name, "") // restores the original value after the test
		os.Unsetenv(name)
	}
	global := filepath.Join(t.TempDir(), "gitconfig")
	writeFile(t, global, nil)
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Chdir(t.TempDir())
	return global
}

// git exports GIT_DIR and the like to hooks and to `git rebase -x` commands,
// and passes git -c settings on in GIT_CONFIG_PARAMETERS, so a test run can
// start with them set. isolateGit must clear them, or tests would read the
// developer's settings and commit into the developer's repository.
func TestIsolateGitClearsRepositoryEnvironment(t *testing.T) {
	developer := filepath.Join(t.TempDir(), ".git")
	runGit(t, ".", "--git-dir", developer, "init", "-q") // --git-dir overrides any GIT_DIR this run started with
	t.Setenv("GIT_DIR", developer)
	t.Setenv("GIT_CONFIG_PARAMETERS", "'sshsig-kms.key'='developer-key'")

	isolateGit(t)
	runGit(t, ".", "init", "-q")
	runGit(t, ".", "config", "sshsig-kms.key", "test-key")

	if got, err := gitConfig("sshsig-kms.key"); err != nil || got != "test-key" {
		t.Errorf("gitConfig = %q, %v; want %q", got, err, "test-key")
	}
	config, err := os.ReadFile(filepath.Join(developer, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(config, []byte("sshsig-kms")) {
		t.Errorf("the test wrote to the developer's repository config:\n%s", config)
	}
}

// tryGit runs git in dir and returns its combined output.
func tryGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runGit runs git in dir and returns its combined output, failing the test
// if git fails.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := tryGit(dir, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// sourceDir is the package's source directory: the working directory go
// test starts in, before any test moves elsewhere.
var sourceDir, _ = os.Getwd()

var testBin struct {
	once sync.Once
	dir  string
	err  error
}

// testBinary builds sshsig-kms with the fakekms tag, once per test run, and
// returns the binary's path.
func testBinary(t *testing.T) string {
	t.Helper()
	testBin.once.Do(func() {
		testBin.dir, testBin.err = os.MkdirTemp("", "sshsig-kms-test")
		if testBin.err != nil {
			return
		}
		cmd := exec.Command("go", "build", "-tags", "fakekms", "-buildvcs=false",
			"-o", filepath.Join(testBin.dir, "sshsig-kms"), ".")
		cmd.Dir = sourceDir
		if out, err := cmd.CombinedOutput(); err != nil {
			testBin.err = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if testBin.err != nil {
		t.Fatal(testBin.err)
	}
	return filepath.Join(testBin.dir, "sshsig-kms")
}

func TestMain(m *testing.M) {
	code := m.Run()
	if testBin.dir != "" {
		os.RemoveAll(testBin.dir)
	}
	os.Exit(code)
}
