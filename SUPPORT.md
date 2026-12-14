# Getting help

| You want to | Go to |
|---|---|
| Learn how to install and use Permiscope | The [documentation](https://permiscope.permit.io/docs/), or `permiscope --help` and `permiscope explain <rule-id>` |
| Understand a finding and how to fix it | `permiscope explain PSC-AUTHZ-001`, or the [rule catalog](docs/rules.md) |
| Ask a question that the docs don't answer | A [blank issue](https://github.com/permitio/permiscope/issues/new), or support@permit.io if it can't be public |
| Report a false positive | The [false positive form](https://github.com/permitio/permiscope/issues/new?template=false-positive.yml) |
| Report a vulnerability Permiscope missed | The [missed finding form](https://github.com/permitio/permiscope/issues/new?template=missed-finding.yml) |
| Ask for a framework or library | The [framework support form](https://github.com/permitio/permiscope/issues/new?template=framework-support.yml) |
| Report a crash or wrong output | The [bug report form](https://github.com/permitio/permiscope/issues/new?template=bug-report.yml) |
| Report a security issue in Permiscope itself | Privately, as described in [`SECURITY.md`](SECURITY.md). Never in a public issue. |
| Contribute a rule, an extractor, or a fix | [`CONTRIBUTING.md`](CONTRIBUTING.md) |

Before you file an issue, run with `-v` and include the Permiscope version (`permiscope --version`), your Python version, and the smallest code that reproduces the problem. Redact anything you can't share; the forms say what triage needs.

Permiscope is maintained by [Permit.io](https://www.permit.io) and its contributors.
