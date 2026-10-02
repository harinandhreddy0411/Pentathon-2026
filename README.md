# Trusted Zone (Medium)

Mobile Security: Shared-Nonce ECDSA Key Recovery chain.

TrustedZone is the attestation client field devices use to prove they have not been tampered with before pulling two cached attestation records out of local storage. The client checks for a tracer process attached to itself, scans its own memory map for injected libraries, and verifies its own signing certificate before it will decrypt those records. Both records were signed by the same backend key using the same nonce. Recover the private key from that collision, derive the key sitting right next to it, and read what the vault was actually protecting.

## Challenge description (for participants)

> **Trusted Zone**  
> **Difficulty:** Medium  
> **Author:** *HarinandhReddy*
>
> TrustedZone gates two cached device-attestation records behind three checks: nothing tracing the process, nothing suspicious mapped into memory, and a signing certificate that matches what the client expects.
>
> Can you get past the gate, recover what signed those records, and find out what the client was really protecting?
>
> **Handout:** `trustedzone.apk`

Give participants: the `trustedzone.apk` only.

## Files

```
TrustedZone/
├── src/                                   Android Studio project (plain Java, no native code)
├── handout/trustedzone.apk                what participants receive
└── admin/
    ├── writeup.md                         Author writeup and solution breakdown
    └── solve.py                           Offline solver - nonce-reuse recovery & flag decrypt
```
