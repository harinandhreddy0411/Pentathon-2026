# Trusted Zone (Medium)

Mobile reverse engineering + applied cryptography: shared-nonce ECDSA key recovery behind a static anti-tamper gate.

TrustedZone is the client apps use to confirm a device hasn't been tampered with before pulling two cached attestation records out of local storage. The client checks for a tracer process, scans its own memory map for injected libraries, and verifies its own signing certificate before it will decrypt and show those two records. Both records are signed with the same nonce. Recover the private key from the collision, derive the key protecting the vault file sitting right next to them, and read what was actually being protected.

## Challenge description (for participants)

> **Trusted Zone**
> **Difficulty:** Medium
> **Author:** <fill in>
>
> TrustedZone gates two cached device-attestation records behind three checks: nothing tracing the process, nothing suspicious mapped into memory, and a signing certificate that matches what the client expects. Pass all three and it hands back two records — signed the same way, which is the mistake.
>
> **Handout:** `trustedzone.apk`

Give participants: the `trustedzone.apk` only.

## Files

```
TrustedZone/
├── src/                                   Android Studio project (plain Java, no native code)
│   └── app/src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/pentathon/trustedzone/MainActivity.java
│       └── assets/                        record_a.enc, record_b.enc, flag.enc
├── handout/trustedzone.apk                what participants receive
└── admin/
    ├── writeup.md                         Author writeup and solution breakdown
    ├── solve.py                           Offline solver - nonce-reuse recovery + flag decrypt
```
