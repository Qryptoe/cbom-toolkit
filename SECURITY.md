# Security policy

This experimental toolkit is not production security software and does not certify cryptographic readiness.

Do not disclose vulnerabilities, credentials or sensitive inventories in public issues. Use GitHub private vulnerability reporting if available; otherwise request a private reporting channel through https://qryptoe.com/ without including sensitive details in the initial message.

Process only trusted synthetic or authorized inventory files. No network discovery is implemented.

The toolkit is not hardened against adversarially large or deeply nested inputs. Use constrained CPU/memory environments and trusted, authorized inventories. Reports and error messages may reveal inventory contents. Do not share them publicly without review. See [release-readiness review](docs/release-readiness.md).

CLI guardrails: 16 MiB per JSON input, post-parse depth of 64 and value count of 500000, duplicate member and nonfinite number rejection, and limited diagnostic output by default. `--verbose-errors` may expose input values. These are not a sandbox and do not protect the Python library API or guarantee safe processing of adversarial inputs.
