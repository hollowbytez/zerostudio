# Security

Report vulnerabilities through GitHub private vulnerability reporting on this
repository (Security → Report a vulnerability). Please do not open a public
issue for an undisclosed vulnerability.

What matters here:

- A ZeroStudio server runs agents and terminals with your OS-user privileges.
  Pairing a client issues a scoped session; treat pairing links like passwords.
- `privacy-core` is experimental cryptography (see the notice in `LEGAL.md`).
  It has not had an independent production audit. Do not rely on it as a VPN
  or messaging product without your own review.
- The local engine (`zero-engine`) only ever loads `.gguf` files you point it
  at, on loopback. ZeroStudio ships no model weights and downloads none.
- API keys entered in the BYOK hub are encrypted before storage; plaintext
  keys are never written to disk by the UI.

The upstream-derived threat model in `core-ui/SECURITY.md` still applies to
the parts inherited from T3 Code.
