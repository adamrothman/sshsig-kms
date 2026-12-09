# sshsig-kms design

Status: built, 2026-10-04; released since v0.1.0, 2026-10-05.

`sshsig-kms` signs git commits and tags with an SSH key held in AWS KMS.
git runs it as `gpg.ssh.program`, in place of `ssh-keygen`. The private
key never leaves KMS, and nothing about it runs as a server: no
`ssh-agent`, no socket, just one KMS call per signature, or two for a
composite key.

## Why

GitHub shows a commit as Verified when its signature checks out against a
signing key registered on the committer's account. SSH signatures are the
simplest kind to make, but `ssh-keygen -Y sign`, which git runs to make
them, can only sign with a private key it can read from a file or reach
through `ssh-agent`.

A key in KMS fits neither. It can't be exported, which is the point: who
may sign is decided by IAM, every signature is logged by CloudTrail, and
access ends when IAM says so, with no copy of the key left behind. The
existing ways to use one for SSH all go through an agent socket
([glassechidna/go-kms-signer](https://github.com/glassechidna/go-kms-signer)'s
`kms-ssh-agent`, or the
[aws-kms-pkcs11](https://github.com/JackOfMostTrades/aws-kms-pkcs11)
provider loaded into an agent; `ssh-keygen -Y sign` can't use a PKCS#11
provider directly). A socket rules them out wherever commands run
sandboxed, such as Claude Code's sandbox on Linux, which blocks Unix
sockets but lets commands reach allowed HTTPS hosts through a proxy.

The first user is a set of Claude Code agents on a Linux host, whose
commits are signed for a GitHub machine account with a key in KMS
(adamrothman/personal-infra, `docs/agent-github-identity.md`). Nothing in
the tool is specific to that.

## Goals

- Sign with a KMS key wherever git runs `gpg.ssh.program`, including in
  a sandbox that allows only HTTPS to AWS.
- Produce exactly what `ssh-keygen -Y sign` produces, so git, OpenSSH
  and GitHub verify it like any other SSH signature.
- Configure through git, in one place.
- Fail closed: never write a signature that doesn't verify against the
  key git asked for.

Not goals: an `ssh-agent`, key providers other than AWS KMS, and signing
outside git's `gpg.ssh.program` contract.

## Interface

### Signing

git signs by running ([git
gpg-interface.c](https://github.com/git/git/blob/v2.47.0/gpg-interface.c#L1072-L1100),
unchanged in substance through v2.56):

    sshsig-kms -Y sign -n <namespace> -f <keyfile> [-U] <file>

- `<keyfile>` holds the public key from `user.signingkey`: the file it
  names, or, for an inline key (`key::ssh-ed25519 AAAA…`), a temporary
  file git writes the value to. git adds `-U` for inline keys, telling
  `ssh-keygen` the private half is in an agent. `sshsig-kms` accepts and
  ignores it.
- `<namespace>` is `git` for commits and tags.
- The signature goes to `<file>.sig`, which git reads and deletes. git
  ignores stdout, and shows stderr if the exit status isn't zero.

A `-Y sign` call with any other arguments fails, naming the argument it
doesn't understand. Every call that isn't `-Y sign` is handed on:
`sshsig-kms` replaces itself with `ssh-keygen` (`execve`, argv
unchanged), so stdin, stdout and the exit status are `ssh-keygen`'s. That covers git's verification calls
(`-Y find-principals`, `-Y check-novalidate` and `-Y verify`, with the
payload on stdin), so `git verify-commit` and `git log --show-signature`
work as usual. `ssh-keygen` is found on `PATH`; if that resolves to
`sshsig-kms` itself, it fails instead of looping. The one exception is a
call with no arguments, which git never makes: instead of starting
`ssh-keygen`'s interactive key generation, it fails with one line naming
its own commands and pointing to the README.

### Commands of its own

- `sshsig-kms public-key <arn>` prints the KMS key's public half as an
  SSH public key line (`ssh-ed25519 AAAA…`). It checks the key is
  `SIGN_VERIFY` with a supported key spec, and is what you register on
  GitHub and point `user.signingkey` at. It needs `kms:GetPublicKey`.
  With two ARNs, an ML-DSA key's and then a classical key's, it prints
  their [composite](#composite-ml-dsa-keys) public key.
- `sshsig-kms version` prints the version it was built as.

## Configuration

Everything is in git config, in a section of its own, read with `git
config --get`, so it has git's scoping: global or per repository,
conditional includes, and `git -c` (which git passes on to commands it
runs):

```ini
[gpg]
	format = ssh
[gpg "ssh"]
	program = sshsig-kms
[user]
	signingkey = ~/.ssh/kms-signing.pub
[commit]
	gpgsign = true
[sshsig-kms]
	key = arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
	profile = signing
```

- `sshsig-kms.key` (required): the KMS key's ARN, or an alias ARN. The
  region comes from the ARN, so there's no region setting.
  For a [composite key](#composite-ml-dsa-keys), its two keys' ARNs.
- `sshsig-kms.profile` (optional): an AWS profile for `sshsig-kms`
  alone. Without it, credentials come from the AWS SDK's default chain
  (environment, shared config and SSO, IMDS). `AWS_PROFILE` would also
  redirect every other AWS tool, which this avoids.

`user.signingkey` and `sshsig-kms.key` can't silently disagree: every
signature is checked against `user.signingkey` before it's written
(below), so a key ARN naming a different key fails the signing.

A profile can supply credentials any way the SDK supports. For example,
a host whose credentials are refreshed into a file by another service
can use `credential_process = /bin/cat <file>`, with the file in the
`credential_process` JSON format.

## Signing in detail

1. Parse the arguments strictly: exactly the signing form above, with
   one file to sign.
2. Read the public key from `<keyfile>` (the first line, in
   `authorized_keys` format; the comment is ignored). It must be one of
   the supported types.
3. Read `sshsig-kms.key` and `sshsig-kms.profile`.
4. Build the data to sign, as OpenSSH does ([PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/PROTOCOL.sshsig)):

       "SSHSIG" ‖ string(namespace) ‖ string("") ‖ string("sha512") ‖ string(SHA-512(file))

   SHA-512 is `ssh-keygen`'s default. For the namespace `git` this is 95
   bytes, well within KMS's 4,096-byte limit for raw messages.
5. Ask KMS to sign it (`Sign`, `MessageType: RAW`), with the algorithm
   the key type calls for (table below). A
   [composite key](#composite-ml-dsa-keys) takes two calls, one to each
   of its KMS keys.
6. Encode KMS's output as an SSH signature.
7. Verify that signature against the public key from `<keyfile>`. If it
   doesn't verify, fail: the ARN names a different key, or KMS returned
   something unexpected.
8. Write the signature blob, armored, to `<file>.sig`:

       "SSHSIG" ‖ uint32(1) ‖ string(public key) ‖ string(namespace) ‖ string("") ‖ string("sha512") ‖ string(signature)

   base64 wrapped at 70 columns between `-----BEGIN SSH SIGNATURE-----`
   and `-----END SSH SIGNATURE-----`, as `ssh-keygen` writes it.

| SSH key type | KMS key spec | KMS signing algorithm | KMS returns | SSH signature |
|---|---|---|---|---|
| `ssh-ed25519` | `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512` (PureEdDSA over the message) | the 64-byte signature | `string("ssh-ed25519") ‖ string(64 bytes)` |
| `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521` | `ECC_NIST_P256`, `_P384`, `_P521` | `ECDSA_SHA_256`, `_384`, `_512` (KMS hashes the message) | DER `(r, s)` | `string(key type) ‖ string(mpint(r) ‖ mpint(s))` |
| `ssh-rsa` | `RSA_2048`, `_3072`, `_4096` | `RSASSA_PKCS1_V1_5_SHA_512` (KMS hashes the message) | the signature, as long as the modulus | `string("rsa-sha2-512") ‖ string(signature)` |
| `ssh-mldsa-44`, `-65`, `-87` | `ML_DSA_44`, `_65`, `_87` | `ML_DSA_SHAKE_256` (pure ML-DSA over the message, empty context) | the signature | `string(key type) ‖ string(signature)` |

These are all of KMS's signing key specs that SSH has a key type for,
which leaves out `ECC_SECG_P256K1` and `SM2`. The first version signed
with Ed25519 and P-256 only; the rest came on 2026-12-07, after the
guidance of that month to move off 256-bit curves.

- **ECDSA.** SSH fixes the hash for each curve (RFC 5656), and KMS offers
  each curve that same hash, so there's nothing to choose.
- **RSA.** SSH has one RSA key type whatever the key's size, and names the
  hash in the signature instead. `ssh-keygen -Y sign` makes `rsa-sha2-512`
  signatures (RFC 8332), which are PKCS #1 v1.5; SSH has no RSA-PSS, so
  KMS's `RSASSA_PSS` algorithms go unused.
- **ML-DSA.** The key types are those of
  [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/)
  (-08), as `golang.org/x/crypto/ssh` implements them: one ML-DSA key,
  signing the message itself with an empty context. That is what KMS's
  `Sign` makes of a raw message, so each signature is still one KMS call.
  **Nothing but Go verifies these yet.** OpenSSH took another route: its
  ML-DSA key types are composites, each an ML-DSA key and a classical one
  signing together, which `sshsig-kms` signs with too: see
  [Composite ML-DSA keys](#composite-ml-dsa-keys). So for a plain ML-DSA
  key `ssh-keygen` can't do git's verification, and GitHub, which as of
  December 2026 accepts no ML-DSA key of either kind, shows the commits
  as Unverified.

A signature whose length depends on the key (RSA, ML-DSA) is passed on
as KMS returns it: one of the wrong length is a signature by a key of
another size, which step 7 reports as such.

KMS has signed with Ed25519 since 2025-11-07. AWS documents the DER
encoding of ECDSA signatures (ANSI X9.62, RFC 3279) but not the format of
Ed25519 ones. The 64 raw bytes were an inference, which the first run
against real KMS confirmed (below); step 7 still checks every signature.

The SSHSIG encoding is written here, about fifty lines on top of
`golang.org/x/crypto/ssh`, rather than taken from a library: the format
is small, fixed, and the part most worth testing directly.

### Time limit

The whole signing, from loading credentials to writing the file, has 8
seconds. KMS should answer in well under one; the margin covers fetching
credentials, a cold connection through a proxy, and the SDK's retries of
throttling and transient errors. A broken network then fails a commit
promptly instead of hanging it.

### Errors

Every failure exits with status 1 and one line on stderr, beginning
`sshsig-kms:` and saying what to fix, for example:

- `sshsig-kms: no KMS key configured: set sshsig-kms.key in git config`
- `sshsig-kms: key type sk-ssh-ed25519@openssh.com is not supported (ecdsa-sha2-nistp256, …, ssh-rsa)`
- `sshsig-kms: KMS key arn:aws:kms:…:key/… did not produce a signature for the key in user.signingkey`
- `sshsig-kms: user.signingkey is a ssh-mldsa44-ed25519 key, which two KMS keys sign for: set sshsig-kms.key to its ML-DSA key's ARN, then its ssh-ed25519 key's`
- AWS's own errors (expired credentials, access denied, a disabled key),
  passed through after the prefix.

No message contains the text `usage:`: when git sees it in a failed
signer's stderr, it adds a hint that OpenSSH is too old, which would
mislead here.

### What it never does

- Write anything of its own but `<file>.sig`, or print anything to stdout
  when signing.
- Print credentials, or cache or store them itself. With an SSO profile,
  the AWS SDK refreshes an expired SSO token in its shared cache
  (`~/.aws/sso/cache`), as the AWS CLI does.
- Talk to anything but AWS: KMS, and whatever the credential chain uses
  (STS, SSO).
- Write a signature it hasn't verified.

## Setting it up

The README walks through this; in outline:

1. Create the key: `aws kms create-key --key-spec ECC_NIST_P521
   --key-usage SIGN_VERIFY`, or another key spec from the table above.
2. Allow whoever signs `kms:Sign` on it, ideally with a
   `kms:SigningAlgorithm` condition, and allow `kms:GetPublicKey` for
   setup.
3. `sshsig-kms public-key <arn> > ~/.ssh/kms-signing.pub`.
4. Add that key on GitHub as a **signing** key (not an authentication
   key), on the account whose email the commits use as committer.
5. Set the git config above. To verify locally too, add the key to an
   allowed-signers file (`gpg.ssh.allowedSignersFile`).

## Testing

- **Against OpenSSH as the reference.** With a local key standing in for
  KMS, Ed25519 and RSA output must be byte-identical to `ssh-keygen -Y
  sign`'s: both are deterministic, so any encoding mistake shows. Output
  for every key spec but ML-DSA's must pass `ssh-keygen -Y verify`,
  including P-256 signatures whose `r` or `s` has leading zero bytes or
  its high bit set, which the mpint encoding must handle.
- **Plain ML-DSA against Go.** OpenSSH can't check these, so the tests
  decode the signature field by field themselves and verify it with
  `crypto/mldsa`. That shares Go's reading of the draft with the code
  under test; there's no second implementation to check against.
- **Composites against OpenSSH's own signatures.** Few installed
  OpenSSHs have the composite key types yet, and CI's don't. So
  `testdata/openssh` holds the public keys and signatures of OpenSSH's
  own SSHSIG tests, for both types, and the composite key's `Verify`
  must accept them and refuse them with either half changed. That
  `Verify` then checks the signatures made here. Where the `ssh-keygen`
  on `PATH` does have a composite type, the tests use it instead.
- **KMS behind an interface.** Tests feed it what KMS returns (DER for
  ECDSA, the signature's bytes otherwise) and malformed variants, and
  check that a signature from a different key, or a key of a different
  size, is refused.
- **End to end with git.** A temporary repository, a real `git commit
  -S`, then `git verify-commit` and `git log --show-signature`; for
  ML-DSA and composite keys, the signature is read out of the commit and
  verified as above. The
  binary under test signs with a local key, a substitution compiled in
  only under a test build tag (`fakekms`), so no released binary can be
  pointed at a local key.
- **Against real KMS.** An integration test behind the `integration`
  build tag, run by hand with a key ARN and credentials from the
  environment. It confirms the format of that key's signatures and
  measures latency. CI has no AWS access.

## CI

On every push to `main` and every pull request, on Linux (amd64 and
arm64 runners) and macOS: `gofmt` check, `go vet`, and `go test -race
./...`, including the end-to-end git test. Go's version comes from
`go.mod`, so CI and releases use the same toolchain.

## Releases

A `v*` tag builds the release:

- static binaries (`CGO_ENABLED=0`, `-trimpath`, the version stamped in
  with `-ldflags`) for Linux and macOS, amd64 and arm64, as plain files
  named `sshsig-kms_<version>_<os>_<arch>`;
- `SHA256SUMS`;
- GitHub artifact attestations (`actions/attest-build-provenance`), so
  anyone can check with `gh attestation verify` that a binary was built
  by this repository's workflow;
- a GitHub release carrying them.

Consumers pin a version and its checksum. Versions follow semver.

## Repository

- `README.md`: what it is and why, setup, configuration, an example IAM
  policy, and limits.
- `LICENSE`: MIT.
- Dependabot for Go modules and GitHub Actions.
- Signed commits required on every branch.
- Go module `github.com/adamrothman/sshsig-kms`. Dependencies: the AWS
  SDK for Go v2 (`config`, `service/kms`) and `golang.org/x/crypto/ssh`.
  The SDK's HTTP client honours `HTTPS_PROXY`, which a sandbox's proxy
  relies on.

## Implementation notes

Found while designing, for whoever builds it:

- **Tests must isolate git from the developer's own configuration.** A
  global `gpg.ssh.program`, such as 1Password's signer, takes precedence
  in ways a test repository's local config doesn't undo: in one trial it
  received the test's throwaway key and refused it. Every test that runs
  git sets `GIT_CONFIG_GLOBAL` to a file of its own and
  `GIT_CONFIG_NOSYSTEM=1`, so tests behave the same on a laptop as in CI.
- **Converting KMS's public key.** `GetPublicKey` returns a DER
  SubjectPublicKeyInfo. `x509.ParsePKIXPublicKey`, then
  `ssh.NewPublicKey`, then `ssh.MarshalAuthorizedKey` turn it into the
  SSH public key line, for every supported key spec (checked offline;
  ML-DSA needs Go 1.27).
  Don't rely on `ssh-keygen -i -m PKCS8` instead: OpenSSH 10.3 on macOS
  can't import an Ed25519 key in that form.

## Alternatives considered

- **An `ssh-agent` backed by KMS**, so `ssh-keygen` itself signs. Needs a
  socket, which sandboxes block, and a process to keep running.
- **A PKCS#11 provider for KMS.** `ssh-keygen -Y sign` doesn't load
  PKCS#11 providers (`-D` only applies to other operations), so it would
  still go through an agent.
- **Sigstore's gitsign**, which signs without a long-lived key. GitHub
  doesn't trust Sigstore's certificate authority, so its commits show as
  Unverified.
- **The key's ARN as the comment on the public key**, so that
  `user.signingkey` alone configures it. It works, including for inline
  keys, but a comment is free text by convention, and a harmless-looking
  edit would break signing. A section of git config says what it is.
- **Environment variables for configuration.** They have to reach every
  process that runs git, including long-running ones that would need a
  restart to see a change; git config is read fresh on every run.
- **An SSHSIG library** (`github.com/hiddeco/sshsig`). It would work; the
  encoding is small enough, and central enough, to own and test here.

## Composite ML-DSA keys

OpenSSH's ML-DSA key types are the composites of
draft-ietf-sshm-composite-sigs-01 (over
draft-ietf-lamps-pq-composite-sigs-18): an ML-DSA key and a classical
key that sign together, so a signature holds while either algorithm
does. `ssh-mldsa44-ed25519` has been in OpenSSH, and on by default,
since 10.6; `ssh-mldsa87-p384` reached its development branch on
2026-12-05 and is in no release yet. `sshsig-kms` signs with both, read
from OpenSSH's source (`ssh-mldsa-eddsa.c`, `ssh-mldsa-ecdsa.c`).

| | `ssh-mldsa44-ed25519` | `ssh-mldsa87-p384` |
|---|---|---|
| Label | `COMPSIG-MLDSA44-Ed25519-SHA512` | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` |
| KMS keys | `ML_DSA_44`, `ECC_NIST_EDWARDS25519` | `ML_DSA_87`, `ECC_NIST_P384` |
| Public key | `string(type) ‖ string(ML-DSA key ‖ 32-byte Ed25519 key)` | `string(type) ‖ string(ML-DSA key ‖ string(P-384 point))` |
| Signature | `string(type) ‖ string(ML-DSA signature ‖ 64-byte Ed25519 signature)` | `string(type) ‖ string(ML-DSA signature ‖ mpint(r) ‖ mpint(s))` |

Both keys sign

    M' = "CompositeAlgorithmSignatures2025" ‖ label ‖ byte(0) ‖ SHA-512(data)

where `data` is step 4's, and the zero byte is the length of an
application context that SSH leaves empty.

- **The classical key** signs M' as it would sign anything: `Sign` with
  `MessageType: RAW` and the key type's own algorithm, giving the same
  bytes as that key type's SSH signature blob.
- **The ML-DSA key** signs M' with the label as its context. `Sign` has
  no parameter for a context, but it does take the 64-byte message
  representative μ of FIPS 204 (`MessageType: EXTERNAL_MU`), which
  carries one. So `sshsig-kms` computes

      μ = SHAKE256(SHAKE256(ML-DSA public key, 64) ‖ byte(0) ‖ byte(len(label)) ‖ label ‖ M', 64)

  from the ML-DSA key in `user.signingkey`, and KMS signs that.

The two `Sign` calls go out at once, so a composite signature takes no
longer than any other. Each half is verified against its half of
`user.signingkey` (step 7), and a failure names the KMS key at fault.

In git config, `sshsig-kms.key` holds both ARNs, with a space between:
the ML-DSA key's and then the classical key's, the order of the key
type's name. `sshsig-kms public-key` takes them the same way, and prints
the composite public key.

- **One setting, not two.** A repository that overrode one of a pair of
  settings would inherit the other, and sign with keys that don't belong
  together. One value is overridden whole. (Two values of one setting
  wouldn't do either: `git config --get` gives the last, which is what
  lets a repository override global config.)
- **Nothing in the value says which key is which**, and finding out from
  KMS would cost a call and a permission on every signature. Instead, a
  mistake is caught: KMS refuses a signing algorithm that doesn't suit
  the key (`InvalidKeyUsageException`), and when it refuses both keys,
  as it does when they are each in the other's place, the error says to
  put the ML-DSA key first. An alias ARN can carry the label, for anyone
  who wants it in the value.

Each key has its own client, so the two can be in different regions, at
the cost of resolving credentials twice.

`x/crypto/ssh` has neither key type, so `composite.go` implements
`ssh.PublicKey` for them: parsing, encoding and verifying.

What this buys today is `git verify-commit` with OpenSSH 10.6 or later.
As of December 2026 GitHub accepts no ML-DSA key of either kind; the
open requests there are for `ssh-mldsa44-ed25519`.

**`ssh-mldsa87-p384` may change.** Its draft is at -01 and OpenSSH
hasn't released it; `ssh-mldsa44-ed25519` itself was renamed between
10.4 and 10.6, which orphaned keys made with 10.4. If the format
changes before release, signatures made now would stop verifying.
`sshsig-kms` follows OpenSSH's development branch as of commit
`0b7ebf7749a6`.

## Answered by the second run against real KMS

On 2026-12-07, for the key types added that day, with `ML_DSA_87`,
`ECC_NIST_P384`, `ECC_NIST_P521` and `RSA_4096` keys in us-west-2, from a
Mac with OpenSSH 10.5p1 and credentials from an SSO profile:

- **How KMS signs a raw message with an ML-DSA key:** with an empty
  context, as the plain ML-DSA key types need. This was an inference
  from `Sign` having no context parameter. `ssh-mldsa-87` signatures
  passed step 7's check and `crypto/mldsa`.
- **Whether KMS signs a μ computed here** (`MessageType: EXTERNAL_MU`),
  as the composites need: it does. `ssh-mldsa87-p384` signatures, from
  the `ML_DSA_87` and `ECC_NIST_P384` keys, passed both halves of step
  7's check.
- **ECDSA and RSA:** `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` and
  `rsa-sha2-512` signatures passed `ssh-keygen -Y verify`, and git
  verified a real commit signed with the P-521 key.
- **A composite's keys the wrong way round:** KMS refused both with
  `InvalidKeyUsageException`, so the error said to put the ML-DSA key
  first.
- **Latency:** once connected, a median of 48–53 ms per signature for
  every key type, the composite included, its two calls going out at
  once. A whole `git commit -S` with the P-521 key took 0.83 s.

The next day, with `ML_DSA_44` and `ECC_NIST_EDWARDS25519` keys, and
Homebrew's OpenSSH 10.6p2 in place of the Mac's own:

- **OpenSSH verifying a composite signature made here:** it does.
  `ssh-mldsa44-ed25519` signatures from the two KMS keys passed
  `ssh-keygen -Y verify`, and `git verify-commit` reported a good
  signature, by an `MLDSA44-ED25519` key, on a real commit signed with
  them. That commit took 0.98 s to make. The Mac's OpenSSH 10.5p1
  couldn't verify it: "unknown or unsupported key type".
- **`ML_DSA_44` alone:** `ssh-mldsa-44` signatures passed, as
  `ssh-mldsa-87` ones had.

Still to see:

- **OpenSSH verifying an `ssh-mldsa87-p384` signature made here.** No
  released OpenSSH has the key type. Until one does, the tests' claim
  rests on `testdata/openssh`.
- **`ML_DSA_65`, `RSA_2048` and `RSA_3072` keys**, which sign with the
  same algorithms as the keys that ran.
- **GitHub** showing a commit signed with a P-384, P-521 or RSA key from
  KMS as Verified.

To check a key:

    SSHSIG_KMS_TEST_KEY=arn:aws:kms:… go test -tags integration -run '^TestKMS$' -v

`SSHSIG_KMS_TEST_KEY` is what `sshsig-kms.key` would be, so for a
composite it is both keys' ARNs.

## Answered by the first run against real KMS

On 2026-10-04, with an `ECC_NIST_EDWARDS25519` key in us-west-2, from a
Mac, with credentials from an SSO profile:

- **The format of KMS's Ed25519 signatures:** the 64 raw bytes. Every
  signature passed step 7's check and `ssh-keygen -Y verify`, and git
  verified real commits signed through it.
- **KMS's latency:** once connected, `Sign` took a median of 31–35 ms
  per run of ten, and 117 ms at the slowest, over 40 signatures. But git
  starts `sshsig-kms` afresh for every signature, and loading credentials
  and connecting took 550–725 ms; a whole `git commit -S` took
  0.70–0.86 s. That leaves the 8-second limit a wide margin, so it
  stays.
