# Private keys committed to a repository

## What shorline found

A private key (PEM, DER, OpenSSH, or a private JWK) or a key store (PKCS#12, JKS) in the
scanned tree. shorline reports only the path, type and size. Key material never appears in any
output.

## Why it matters

This has nothing to do with quantum computers. Anyone with read access to the repository, its
forks, its CI logs or its history can use the key today.

## What to do

1. **Rotate the key.** Assume it is compromised: issue a new key and certificate, and revoke
   the old certificate.
2. **Remove it from history**, not just from the latest commit (`git filter-repo` or the BFG),
   then force-push and ask collaborators to re-clone. See GitHub's guide:
   https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository
3. **Load keys at runtime** from a secret manager or environment.
4. If it is a **test fixture** on purpose, keep it under `tests/` (findings there are downgraded
   one severity level), or suppress it with a reason:
   `# shorline: ignore SL-SECRET-001 -- throwaway test key`

When you rotate, it is a good moment to pick an algorithm with a PQ migration path (see
`hybrid-why`).
