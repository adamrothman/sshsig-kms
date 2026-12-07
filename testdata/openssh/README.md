Signatures made by OpenSSH's `ssh-keygen -Y sign` with its composite
ML-DSA key types, which `TestCompositeVerifiesOpenSSH` checks
`sshsig-kms` verifies. They are OpenSSH's own test data, copied unchanged
from `regress/unittests/sshsig/testdata` in
[openssh-portable](https://github.com/openssh/openssh-portable), which is
under a BSD licence (its `LICENCE` file):

- `mldsa44-ed25519.pub`, `mldsa44-ed25519.sig`, `signed-data` and
  `namespace` from the 10.6p2 release (tag `V_10_6_P2`);
- `mldsa87-p384.pub` and `mldsa87-p384.sig` from the development branch
  at commit `0b7ebf7749a6`, signing the same data in the same namespace.
