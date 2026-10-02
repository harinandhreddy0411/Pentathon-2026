# Trusted Zone - Writeup

## What it is

Single-activity Java app. No UI beyond a status line. On launch it runs three checks, and if they pass, decrypts two bundled records and shows them.

## Files in the APK

- `assets/record_a.enc`, `assets/record_b.enc` - AES-CBC encrypted. Each decrypts to a JSON blob: an attestation message plus an ECDSA (P-256) signature over it.
- `assets/flag.enc` - AES-CBC encrypted under a key derived from the ECDSA private key. No gate on extracting it; the protection is cryptographic, not access control.
- `classes.dex` - the three checks, the key reconstruction, the decrypt call.

## The gate

- `TracerPid` read from `/proc/self/status`, must be 0.
- `/proc/self/maps` scanned for `frida`, `xposed`, `substrate`, `gadget`.
- SHA-256 of the app's own signing cert checked against a hardcoded hash.

All three pass, the app XORs two hardcoded byte arrays into an AES key and decrypts the two records for display.

## Where it actually breaks

`KEY_PART_A` and `KEY_PART_B` are static fields, visible in any decompile. Reading them and XORing by hand gets the AES key without running the app, bypassing anything, or touching Frida. Same for the three asset files - plain zip entries, `unzip` gets them regardless of whether the app ever launches. The three checks gate the app's own UI, not the underlying data. Noting this here because it changes what "difficulty" means for this challenge: the real skill filter is the crypto step below, not the RE step above it.

## The vulnerability

Both records share the same `r` - same nonce used for two different signatures:

```
s1 = k^-1 (h1 + r*d) mod n
s2 = k^-1 (h2 + r*d) mod n
```

```
k = (h1 - h2) * inverse(s1 - s2) mod n
d = (s1*k - h1) * inverse(r) mod n
```

`d` recovered this way derives the flag key: `SHA-256(d)[:16]`.

## Solve

1. Decompile, pull `KEY_PART_A`, `KEY_PART_B`, `RUNTIME_IV` out of `MainActivity`. XOR A and B for the AES key.
2. `unzip` the APK, decrypt `record_a.enc` / `record_b.enc` with that key and IV.
3. Confirm shared `r`. Recover `k`, then `d`.
4. `SHA-256(d)[:16]` decrypts `flag.enc`.

`admin/solve.py` does steps 2-4 given the key from step 1.

## Build

Built outside the normal SDK toolchain (`javac` plus a community Android API stub, `d8` for dexing, ARSCLib for manifest/resource packaging, a dedicated keystore for signing, not the debug cert). `src/` is a standard Gradle project for anyone who wants to rebuild it the normal way; it is not how the shipped handout was produced. The signing keystore is intentionally not committed, see `.gitignore`.

## Answer key

- `k` is fixed by the generator, see `generate_challenge.py`.
- Flag: `pentathon{sh4r3d_n0nc3_l34k5_th3_k3y}`
