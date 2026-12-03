# SSH

## What shorline found

`KexAlgorithms` without a post-quantum method, SSH keys (RSA, ECDSA, Ed25519), or a live SSH
server (`shorline probe ssh://host`) that does not offer PQ key exchange.

## Key exchange (urgent, and easy)

OpenSSH has shipped post-quantum hybrid key exchange for years:

| OpenSSH | Change |
|---|---|
| 9.0 | `sntrup761x25519-sha512@openssh.com` becomes the default KEX |
| 9.9 | adds `mlkem768x25519-sha256` (available by default) and the un-suffixed `sntrup761x25519-sha512` name |
| 10.0 | `mlkem768x25519-sha256` becomes the default KEX |
| 10.1 | `ssh` warns when a non-PQ key exchange is negotiated (`WarnWeakCrypto`, on by default) |

If you **don't** set `KexAlgorithms`, a modern OpenSSH already prefers PQ key exchange. If you
**do** set it, put the PQ methods first:

```
# shorline: post-quantum hybrid key exchange first; mlkem768x25519-sha256 needs OpenSSH >= 9.9
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

`shorline scan . --fix` only *prepends* these names. It never removes your entries. Run
`sshd -t` before reloading: an unknown algorithm name stops sshd from starting.

## Host and user keys (monitor, not urgent)

There is no standard post-quantum SSH host or user key type in OpenSSH yet. Your Ed25519, ECDSA
and RSA keys are flagged as MEDIUM with "monitor" advice: make sure key exchange is PQ (that
protects session confidentiality), and watch OpenSSH release notes for PQ signature keys.

## References

- OpenSSH 9.0: https://www.openssh.com/txt/release-9.0
- OpenSSH 9.9: https://www.openssh.com/txt/release-9.9
- OpenSSH 10.0: https://www.openssh.com/txt/release-10.0
- OpenSSH 10.1: https://www.openssh.com/txt/release-10.1
