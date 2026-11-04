# ADR-0009: Argon2id, with parameters stored in the hash

**Status:** Accepted · **Date:** 2026-11-04

## Context

Passwords are low-entropy secrets. A stolen database is a brute-force problem,
and modern attackers brute-force on GPUs, where a fast hash is worth billions
of guesses per second.

Whatever cost parameters are correct today will be too low in three years.
Raising them must not require a password reset for every existing user.

## Decision

**Argon2id**, with OWASP-aligned defaults: 64 MiB memory, 3 iterations,
parallelism 2, 16-byte salt, 32-byte key. All five are configurable.

The hash is stored in PHC string format, so it carries its own parameters:

```
$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>
```

`Verify` reports `needsRehash` when the stored parameters are weaker than the
current configuration. The login handler — the one place that holds the
plaintext — rehashes and saves, so the fleet upgrades itself as people sign
in.

Comparison uses `subtle.ConstantTimeCompare`. `DummyVerify` burns equivalent
work when no account matches, so login timing does not reveal whether an
address is registered.

`PasswordHash` requires a leading `$`, which catches a plaintext password
written into the hash column.

## Alternatives considered

**bcrypt.** Battle-tested and fine. Its work factor is CPU-only, so a GPU
attacker gets the full parallelism advantage. It also silently truncates at 72
bytes, which quietly weakens long passphrases — exactly the passwords you most
want to reward.

**scrypt.** Memory-hard and a reasonable choice. Argon2id is the current
recommendation (Password Hashing Competition winner, OWASP's first
suggestion), and combines Argon2i's side-channel resistance with Argon2d's
GPU resistance.

**PBKDF2.** Required in some FIPS contexts, and that is the only reason to
choose it. CPU-only, so it is the weakest of these against the attack that
actually happens.

**Argon2id with fixed, compiled-in parameters.** Would mean a code change and
a migration to raise the cost. Storing parameters in the hash is free and is
the entire reason transparent rehash is possible.

**Pepper (a secret added before hashing).** Real additional protection if the
secret lives outside the database — an HSM or a KMS. Rejected for now because
a pepper stored in the same environment as the database password protects
against nothing, and rotating a pepper requires rehashing every password.

## Consequences

**Good.** 64 MiB per hash makes large-scale GPU cracking expensive. Cost can
be raised at any time and existing users upgrade on next login. Login timing
is equalised across the "unknown account" and "wrong password" paths.

**Bad.** Each hash costs ~50 ms and 64 MiB. A burst of logins is a real memory
spike — 100 concurrent logins is 6.4 GiB. This is the reason hashing happens
strictly outside the database transaction: holding a pooled connection for the
duration would make the pool, not the CPU, the bottleneck.

**Accepted risk.** Hashing cost is a denial-of-service vector. Mitigated by
`MaxPasswordLength` (a 10 MB "password" would otherwise burn seconds of CPU)
and by the per-IP rate limit on the login route.

## When to revisit

Raise `AUTH_ARGON2_MEMORY_KIB` first when hardening — memory cost is what
defeats GPUs, iterations mostly cost you. Re-benchmark roughly annually
against the production instance type.

Add a pepper when there is a KMS or HSM to hold it. Not before: a pepper in
the same `.env` as the database password is theatre.

Reconsider the algorithm only if Argon2id is broken, or if a compliance regime
mandates something else.
