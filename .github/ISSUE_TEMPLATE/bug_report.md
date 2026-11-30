---
name: Bug report
about: Report a problem with cryptography-suite
labels: [type:bug, status:needs-triage]
---

**Do not report exploitable vulnerabilities here.** Follow
[SECURITY.md](../../SECURITY.md) instead.

## What happened

<!-- Steps to reproduce, expected behavior, and actual behavior. Include the
ErrorCode if one was raised (and the CLI exit code, for cryptosuite). Never
paste keys, plaintext, context values, or real envelopes. -->

## Environment

Paste the output of `cryptosuite --output json doctor`, or fill in:

- cryptography-suite version or commit:
- Provider distributions and versions, if any:
- Python version:
- Operating system:
- pyca/cryptography and OpenSSL versions:

## Area

- [ ] Envelope format or suite
- [ ] Protector, policy, or trusted keys
- [ ] A provider: HPKE, quorum, hierarchical, AWS, Google Cloud, Azure, or Vault
- [ ] Streaming, range reads, or the filesystem sink
- [ ] Audit chain or OpenTelemetry
- [ ] COSE-HPKE
- [ ] Command line
- [ ] JavaScript implementation
- [ ] Documentation
