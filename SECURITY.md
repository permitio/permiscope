# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.5.x | Yes |
| < 0.5 | No |

Fixes ship in a new patch release of the latest minor version. Pin the GitHub Action and the pre-commit hook to a release tag, and update when a security release is announced in the [release notes](https://github.com/permitio/permiscope/releases).

## Verify a release

Every release after 0.4.2 carries a `SHA256SUMS` file. Releases made while the repository is public also carry build provenance: a signed record that this repository's release workflow built the file.

```bash
gh release download vX.Y.Z --repo permitio/permiscope --dir permiscope-release
cd permiscope-release
sha256sum --check --strict SHA256SUMS
gh attestation verify *.whl --repo permitio/permiscope --signer-workflow permitio/permiscope/.github/workflows/release.yml
```

The sdist and wheel of those releases also carry a signed CycloneDX SBOM. To check it, add `--predicate-type https://cyclonedx.org/bom` to the last command.

## Reporting a vulnerability

Report security issues in Permiscope itself privately, through [GitHub's private vulnerability reporting](https://github.com/permitio/permiscope/security/advisories/new) on this repository, or by email to `security@permit.io`.

Please don't open a public issue, discussion, or pull request for a vulnerability, especially one that could help someone evade detection or abuse generated reports.

A useful report says which component is affected, which version or commit, how to reproduce the problem (a minimal repository or file is ideal), and what an attacker gains.

## What to expect

- We acknowledge reports within 5 business days.
- We confirm or rule out the issue and agree on a disclosure date with you, normally within 90 days of the report.
- We credit you in the advisory and the release notes, unless you prefer not to be named.

## In scope

- **The engine and CLI**: anything that makes Permiscope execute or import the scanned project's code, open a network connection, write outside the files you asked for, or print a secret it should have redacted.
- **The Agent Skill**: instructions in `SKILL.md` or `references/` that could lead an assistant to run untrusted code, leak repository content, or follow instructions planted in the scanned repository.
- **The GitHub Action and the pre-commit hook**: script injection through inputs, file paths, or report content, and anything that raises the job's permissions.
- **The HTML report**: anything in scanned content that makes the page run script or load an external resource.

## Out of scope

- Vulnerabilities that Permiscope does or doesn't find in your code. A missed finding or a false positive is a bug; please use the [issue forms](https://github.com/permitio/permiscope/issues/new/choose).
- The example applications under `examples/`. They are insecure on purpose, for evaluation. Never deploy them.
- Your coding assistant and its model provider, which have their own security programs.

Permiscope analyzes source code statically. It can't guarantee that it finds every authentication or authorization flaw, and its findings don't replace penetration testing or a compliance audit.
