# Phase 8A — protocol configuration evidence

Two new independent, narrowly scoped detectors: Nginx ssl_protocols (one directive) and OpenSSH server KexAlgorithms / HostKeyAlgorithms (two directives). The previous 14 detectors and unified export remain separate. New scanner supports only exact filenames nginx.conf and sshd_config, not drop-in discovery. Sources: https://nginx.org/en/docs/http/ngx_http_ssl_module.html and https://man.openbsd.org/sshd_config .

```sh
python -m qryptoe_pcde.configuration ./authorized-synthetic-input
python -m tools.check_pcde_configuration
```

Extract static declarations and allowlisted values; report source path and line. Retain SSH list operators separately so a removal does not look like a positive configured capability. Do not compute defaults, inheritance, Match, Include, version support or effective settings. No network probing or daemon invocation. Unsupported quoted/escaped syntax fails closed for an entire file; Nginx variable syntax also excluded. Unknown values or wildcard lists are reported as gaps, not guessed. No absence-of-crypto conclusion from missing declarations. Raw source, unknown tokens, paths in includes and Match criteria are not emitted. Output paths remain sensitive. This is not a full configuration parser or validator.

Nine hand-labeled realistic-shaped synthetic cases include modern/legacy directives, comments, default-only files, nested and multiline Nginx directives, SSH modifiers, Match and unsupported syntax. Nine dedicated tests cover parsing, limits of supported syntax, privacy and suffixless discovery. Verified: all nine labeled cases matched exactly (six expected and six observed declarations), and all 71 PCDE tests passed. See [recorded evidence](evidence/pcde-phase8a-2026-12-15.json). Phase 11A adds opt-in shared coordinator and cache integration (verified in Phase 11A). Configuration declarations are preserved only in the evidence sidecar, not mapped to CBOM assets or effective runtime settings. No main or release-candidate changes.
