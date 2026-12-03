# Crypto-agility

## What shorline found

The same algorithm literal (for example `"RS256"`, `"P-256"`, `"secp256r1"`, or `2048` next to
RSA) hard-coded in three or more files.

## Why it matters

Centralize algorithm choice so you can swap it once. If the new PQC standards also need to
change later, you'll be glad you did.

Research continues on the mathematics under the new PQC standards. Being able to change
algorithms quickly is as valuable as the first migration, and it is the reason to deploy
**hybrid** in the first place.

## What to do

- Define algorithm choices in one config module or environment variable, and pass them down.
- Keep algorithm identifiers out of wire formats where you can. Where you can't (JWT `alg`,
  certificate OIDs), negotiate or allow-list them centrally.
- Write tests that run with a non-default algorithm, so the abstraction actually gets exercised.

```python
# config.py
SIGNING_ALG = os.environ.get("SIGNING_ALG", "ES256")

# everywhere else
token = jwt.encode(claims, key, algorithm=config.SIGNING_ALG)
```
