# Go public-mode checker

Everything a Kinfold server must enforce, checked against the vectors with only the Go standard library: strict Ed25519 verification and the X25519 and X-Wing key checks (PROTOCOL.md §3.3, §3.5), the RFC 9180 case, identities and identity chains, every member-log entry and case (public outcome and public state, §6.2), the checks a server makes before storing an envelope (§7.5) or a stored object (§8.7), watch grants (§14.1), the pushes and relay signatures a server builds (§14.2, §14.4), and the server's identity document, setup code, move notices and login (§13). The `post_quantum` group gets the same public checks: its keys, its log and cases, and its envelopes.

```sh
go run . ../../spec/vectors/kinfold-v0.json      # Go 1.24 or later; 1,370 checks
```

It decrypts nothing, because a server can't. It derives the vectors' X-Wing public keys from their seeds (`crypto/mlkem`, `crypto/sha3`), but never seals or opens with X-Wing: a server has no reason to. Its `apply`, `envelopeCheck` and `objectCheck` functions are meant to grow into the server's protocol package.
