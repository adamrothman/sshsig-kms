# sshsig-kms

Sign git commits and tags with an SSH key held in AWS KMS.

git runs `sshsig-kms` as `gpg.ssh.program`, in place of `ssh-keygen`. Each
signature is one KMS `Sign` call, or two for a
[composite key](#composite-keys): the private key never leaves KMS, and
there's no `ssh-agent`, socket or background process. The signatures are
exactly what `ssh-keygen -Y sign` makes, so git, OpenSSH and GitHub verify
them like any other SSH signature, and GitHub shows the commits as
**Verified**.

## Why

`ssh-keygen -Y sign`, which git runs to make SSH signatures, can only sign
with a key it can read from a file or reach through `ssh-agent`. A KMS key
can't be exported, which is the point: IAM decides who may sign, CloudTrail
logs every signature, and when access ends no copy of the key is left
behind. The existing ways to use a KMS key for SSH all go through an agent
socket, which sandboxes such as Claude Code's on Linux block. `sshsig-kms`
needs nothing but HTTPS to AWS, and honours `HTTPS_PROXY`.

## Install

Download the binary for your platform from the
[releases](https://github.com/adamrothman/sshsig-kms/releases), check it,
and put it on your `PATH`:

```sh
version=0.1.0
platform=linux_amd64   # or linux_arm64, darwin_amd64, darwin_arm64
file=sshsig-kms_${version}_${platform}
base=https://github.com/adamrothman/sshsig-kms/releases/download/v$version
curl -fsSLO "$base/$file" -O "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$file" --repo adamrothman/sshsig-kms
mkdir -p ~/.local/bin
install -m 0755 "$file" ~/.local/bin/sshsig-kms
```

`gh attestation verify` checks that this repository's release workflow
built the binary. Or build it yourself:

```sh
go install github.com/adamrothman/sshsig-kms@latest
```

git's verification calls (`git verify-commit`, `git log --show-signature`)
go through to OpenSSH, so `ssh-keygen` (OpenSSH 8.2p1 or later) must be on
your `PATH` too.

## Set up

1. Create the key:

   ```sh
   aws kms create-key --key-spec ECC_NIST_P521 --key-usage SIGN_VERIFY \
     --description "git commit signing"
   ```

   Other key specs work too: see [Key types](#key-types).

2. Allow whoever signs to call `kms:Sign` on the key, and allow
   `kms:GetPublicKey` for the next step. See [IAM policy](#iam-policy).

3. Save the public key. `public-key` gets credentials the way signing
   does: from `sshsig-kms.profile` if it's set (step 5), and otherwise from
   the AWS SDK's default chain, so prefix `AWS_PROFILE=<profile>` to use a
   particular profile now:

   ```sh
   sshsig-kms public-key arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab \
     > ~/.ssh/kms-signing.pub
   ```

4. On GitHub, add that key as a **signing** key, not an authentication key
   (Settings → SSH and GPG keys → New SSH key → Key type: Signing Key), on
   the account whose email your commits use as committer.

5. Configure git:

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

To verify signatures locally as well, add the key to an allowed-signers
file:

```sh
echo "you@example.com $(cat ~/.ssh/kms-signing.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git verify-commit HEAD
```

## Key types

`sshsig-kms` signs with every kind of KMS signing key that SSH has a key
type for, and with OpenSSH's composite ML-DSA key types, each of which is
two KMS keys:

| SSH key type | KMS key spec | KMS signing algorithm |
|---|---|---|
| `ssh-mldsa87-p384` | `ML_DSA_87` and `ECC_NIST_P384` | `ML_DSA_SHAKE_256` and `ECDSA_SHA_384` |
| `ssh-mldsa44-ed25519` | `ML_DSA_44` and `ECC_NIST_EDWARDS25519` | `ML_DSA_SHAKE_256` and `ED25519_SHA_512` |
| `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87` | `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` | `ML_DSA_SHAKE_256` |
| `ecdsa-sha2-nistp521` | `ECC_NIST_P521` | `ECDSA_SHA_512` |
| `ecdsa-sha2-nistp384` | `ECC_NIST_P384` | `ECDSA_SHA_384` |
| `ssh-rsa`, signing as `rsa-sha2-512` | `RSA_2048`, `RSA_3072`, `RSA_4096` | `RSASSA_PKCS1_V1_5_SHA_512` |
| `ecdsa-sha2-nistp256` | `ECC_NIST_P256` | `ECDSA_SHA_256` |
| `ssh-ed25519` | `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512` |

Signing works with all of them. What can verify the signatures, as of
December 2026, differs:

| SSH key type | OpenSSH, and so `git verify-commit` | GitHub |
|---|---|---|
| ECDSA, RSA, Ed25519 | yes | yes |
| `ssh-mldsa44-ed25519` | 10.6 or later | not yet |
| `ssh-mldsa87-p384` | the development branch only; in no release | not yet |
| `ssh-mldsa-44`, `-65`, `-87` | no | no |

For signatures that verify everywhere today, use `ECC_NIST_P521` or
`RSA_4096`.

- **Composite keys** (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) are
  OpenSSH's ML-DSA key types: an ML-DSA key and a classical key that sign
  together, so a signature holds while either algorithm does. See
  [Composite keys](#composite-keys) for their setup. `ssh-mldsa87-p384`
  follows OpenSSH's development branch, and could change before OpenSSH
  releases it, in which case signatures made now would stop verifying.
- **Plain ML-DSA keys** (`ssh-mldsa-44`, `-65`, `-87`) follow
  [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/),
  which Go's `golang.org/x/crypto/ssh` implements and OpenSSH doesn't.
  `git verify-commit` can't check these signatures.

GitHub won't accept an ML-DSA public key of either kind, so those commits
show as Unverified there.

To move to another key, create it, repeat the steps under
[Set up](#set-up) from step 2, and leave the old public key on GitHub and
in your allowed-signers file, so that the commits it signed still verify.

### Composite keys

A composite key is two KMS keys, and each signature one `Sign` call to
each, made at once. Create both. Wherever the two are named together,
they go in the order of the key type's name: the ML-DSA key first.

```sh
aws kms create-key --key-spec ML_DSA_44 --key-usage SIGN_VERIFY \
  --description "git commit signing, ML-DSA half"
aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY \
  --description "git commit signing, Ed25519 half"
sshsig-kms public-key <ML-DSA key ARN> <Ed25519 key ARN> > ~/.ssh/kms-signing.pub
```

```ini
[sshsig-kms]
	key = <ML-DSA key ARN> <Ed25519 key ARN>
```

If the two are the wrong way round, signing fails and says so.

The IAM policy must allow `kms:Sign` on both keys. For the ML-DSA key the
`kms:MessageType` is `EXTERNAL_MU`, not `RAW`: a composite's ML-DSA
signature has a context, which KMS can't be given, so `sshsig-kms` hands
KMS the hash that includes it.

## Configuration

`sshsig-kms` reads its settings with `git config --get`, so they have
git's scoping: global or per repository, conditional includes, and
`git -c`.

- `sshsig-kms.key` (required): the KMS key's ARN, or an alias ARN. The
  region comes from the ARN. For a [composite key](#composite-keys), its
  two keys' ARNs with a space between: the ML-DSA key's, then the
  classical key's.
- `sshsig-kms.profile` (optional): an AWS profile for `sshsig-kms` alone.
  Without it, credentials come from the AWS SDK's default chain
  (environment, shared config and SSO, instance metadata). Setting
  `AWS_PROFILE` instead would redirect every other AWS tool too.

`user.signingkey` must be the KMS key's public key. Every signature is
checked against it before it's written, so a `sshsig-kms.key` naming a
different key fails the commit rather than producing a signature nobody
can verify.

A profile can get credentials any way the SDK supports. For example, a host
whose credentials another service refreshes into a file can use

```ini
[profile signing]
credential_process = /bin/cat /path/to/credentials.json
```

with the file in the `credential_process` JSON format.

## IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SignGitCommits",
      "Effect": "Allow",
      "Action": "kms:Sign",
      "Resource": "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "Condition": {
        "StringEquals": {
          "kms:SigningAlgorithm": "ECDSA_SHA_512",
          "kms:MessageType": "RAW"
        }
      }
    },
    {
      "Sid": "ReadSigningPublicKey",
      "Effect": "Allow",
      "Action": "kms:GetPublicKey",
      "Resource": "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  ]
}
```

That signing algorithm is a P-521 key's; [Key types](#key-types) lists the
others. The key's key policy must let IAM policies grant access, as the
default key policy does.
To grant access by alias instead of by key ARN, see AWS's
[Use aliases to control access to KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/alias-authorization.html).

## Limits

- Only the key types under [Key types](#key-types). SSH has no key type
  for `ECC_SECG_P256K1` or `SM2` keys.
- Linux and macOS.
- Only the signing git asks for (`-Y sign`). Every other call goes to
  `ssh-keygen` unchanged, except a bare `sshsig-kms`, which names its own
  commands.
- Each signature has 8 seconds, from loading credentials to writing it, so
  a broken network fails a commit promptly instead of hanging it.
- `sshsig-kms` talks to nothing but AWS: KMS, and STS or SSO if your
  credentials need them. It never prints credentials, or caches or stores
  them itself. With an SSO profile, the AWS SDK refreshes an expired SSO
  token in its shared cache (`~/.aws/sso/cache`), as the AWS CLI does.

## Development

```sh
go test ./...
```

The tests need `git` and `ssh-keygen`, which checks the signatures of
every key type it has. Go's `crypto/mldsa` checks plain ML-DSA
signatures, and composite ones where `ssh-keygen` is too old for them:
`testdata/openssh` holds OpenSSH's own composite signatures, which the
verifying code must accept. The end-to-end test builds
`sshsig-kms` with the `fakekms` build tag, which signs with a local key in
place of KMS: in that build, `sshsig-kms.key` names a private key file. No
release binary can do that.

To test against real KMS, with credentials from the environment:

```sh
SSHSIG_KMS_TEST_KEY=arn:aws:kms:… go test -tags integration -run '^TestKMS$' -v
```

`SSHSIG_KMS_TEST_KEY` is what `sshsig-kms.key` would be, so for a
composite key it is both ARNs, in quotes.

The design is in [docs/design.md](docs/design.md).

## License

MIT
