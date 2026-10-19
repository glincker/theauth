---
"@glinr/theauth": patch
---

Security fix for SAML sign-in (`sso.saml`): the signature check skipped the digest comparison whenever the signed `Reference` pointed at nothing in the document or lacked digest elements, and it did not tie the signature to the assertion the login is read from. A signature that was valid over unrelated content, or a signed assertion placed next to an attacker's unsigned one (signature wrapping), could authenticate a user chosen by the attacker. The check now fails closed: exactly one `Reference` with a digest, a unique referenced element, a signature that sits inside the element it covers, exactly one assertion in the document, and a signature that covers that assertion (directly or through the Response).

This patch is a targeted fix. It does not add exclusive canonicalization, X.509 certificate parsing (the `cert` option still has to be a PEM public key), issuer pinning, `InResponseTo` enforcement or a replay cache, and `wantAuthnResponseSigned: false` still disables the check. Those arrive with the rewritten verifier in version 2. If you rely on SAML, do not set `wantAuthnResponseSigned: false`, or terminate SAML in a dedicated SAML library or identity broker until you can upgrade.
