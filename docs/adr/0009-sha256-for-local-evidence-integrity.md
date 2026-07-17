# Use SHA-256 for local evidence integrity only

The first release computes an Evidence Fingerprint from canonical incident, version, contract, and timeline content to detect accidental or unexplained changes and reproduce verdicts. This is deliberately not presented as encryption, signer authentication, or non-repudiation; HMAC or digital signatures are deferred until evidence must cross a trust boundary.
