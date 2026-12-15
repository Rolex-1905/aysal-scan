# Changelog

All notable changes to Aysal-Scan are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [1.1.0.dev10] - 2026-12-12 (development milestone; not published)

dev9 was checked against a real `docker save` on Kali and still reported 66 INFO findings: the apk database has
two more digest formats than the one dev9 handled.

### Fixed
- **apk package databases are fully recognized.** `lib/apk/db/installed` holds `C:` (package) digests and `Z:` (file)
  digests; dev9 only skipped `C:`. `lib/apk/db/triggers` lines (a digest followed by paths) are also skipped.
  Verified on the real Alpine 3.20 rootfs: 0 findings at `--min-severity INFO`, and the planted Stripe key and the
  `ENV` token are still found.
- **Other digest-only lines** that produced the same noise: `go.sum` / `go.work.sum` (`h1:` hashes) and Python wheel
  `*.dist-info/RECORD` lines (`sha256=` hashes).
- A digest line must match **in full**. A credential appended to a digest line, or the same digest shape in an
  ordinary file, is still reported.

### Changed
- Digest recognition is now by whole line (`_is_checksum_line`) rather than by token, which is stricter.

---

## [1.1.0.dev9] - 2026-12-11 (development milestone; not published)

Found by scanning a real `docker save` of alpine (75 files): 2,700 INFO findings and one real secret. Every
INFO finding was a CA-certificate line, an apk public key or an apk package checksum.

### Fixed
- **Certificates, public keys and package checksums are no longer reported as "High Entropy String".**
  - `CERTIFICATE`, `TRUSTED CERTIFICATE`, `CERTIFICATE REQUEST`, `X509 CRL`, `PUBLIC KEY` and `RSA PUBLIC KEY` PEM
    blocks are skipped by the entropy fallback, but only when the block is well formed: it must end with its
    matching `END` line, contain only base64, and decode to a DER structure (a real certificate or public key
    always starts with an ASN.1 SEQUENCE). Anything else is still scanned.
  - SSH public-key lines (`ssh-ed25519 AAAA...`, `ssh-rsa`, `ecdsa-sha2-*`), SRI hashes (`sha512-...`) and apk
    `C:Q1...=` checksums are skipped. The same-looking token elsewhere, or a secret on the same line, is still
    reported.
  - **Only the entropy fallback is switched off.** Private keys, AWS keys, tokens and every other named rule keep
    running on the same lines, so a credential hidden inside a fake "certificate" is still found.
- **Two locations that looked identical in the report were different files.** Paths were shortened from the left,
  which cut off the layer number and the directory (`/usr/share/apk/keys/x` and `/etc/apk/keys/x` both became
  `…pk/keys/x`). Shortening now keeps `image.tar!layerN!`, and any paths that would still look the same are shown
  in full.
- **"Hidden by --min-severity" now says what is hidden**, for example `2701  (1 medium, 2700 info)`, and prints a
  hint when MEDIUM or higher findings are among them. Before, a real MEDIUM credential was indistinguishable from
  thousands of INFO lines.

### Added
- `tests/test_public_material.py`: 24 tests, including an image shaped like the real alpine test and the opposite
  direction (private keys, named rules inside a fake certificate, unterminated or non-DER "certificates" must still
  be reported).

---

## [1.1.0.dev8] - 2026-12-09 (development milestone; not published)

Found by the first run against a real `docker save` image on Kali.

### Fixed
- **An image or archive that could not be opened produced "No secrets found / PASSED"** with only a bare
  "1 member(s) could not be read". A file written by `sudo docker save -o` belongs to root, so a normal user
  could not read it and the planted secret was missed without any real explanation. Now:
  - every "could not be read" note says why (for example `Permission denied`), and a permission problem prints the fix
    (`sudo chown $USER <file>`);
  - **an archive or image you name directly that yields nothing readable stops the scan with exit code 2** instead of a
    clean pass, as SECURITY.md promises (an empty but valid archive is still a clean pass).
- Reproduced with a root-owned `0600` file read as an unprivileged user; regression tests cover it.

### Added
- Tests for the layout current Docker writes (`blobs/sha256/*`, compressed or plain layers, `index.json` next to
  `manifest.json`, directory entries).
- CI now also runs Python 3.13 and 3.14 on Linux (Kali ships 3.14); the full suite passes on 3.14.

## [1.1.0.dev7] - 2026-12-06 (development milestone; not published)

Quality, robustness and release engineering; tests in `tests/test_robustness.py`.

### Fixed (found by randomized testing)
- **A malformed `AysalScanignore` crashed the whole scan with a traceback** (for example a line containing a lone
  backslash), so a hostile repository could stop a scan. Invalid patterns are now skipped, counted and reported;
  the valid ones still apply.
- **A damaged archive could raise an uncaught decompression error** (`zlib.error`, `lzma.LZMAError`). All archive,
  tar and image-layer reads now report "could not be read" instead.
- A cosmetic self-scan hit: a docstring quoted the exact code the false-positive rule ignores.

### Added
- **Confidence** (`high`/`medium`/`low`) on every finding, separate from severity, in all report formats
  (JSON `schema_version` is now `1.2`; the field is optional and additive), and `--min-confidence` to leave out
  weaker findings.
- GitHub Action inputs `since` and `archives`.
- CI: a **lint and type-check job** (ruff for real errors, mypy; all clean) and a job that runs the real Action
  `entrypoint.sh` through 16 input scenarios (`scripts/test_action_entrypoint.sh`).
- Randomized, seeded robustness tests: hostile text, damaged archives, random ignore files and hostile file names must
  never crash a scan, and no finding may ever contain a raw secret. A one-off 150 s campaign (about 249,000 scans of
  random hostile text, about 124,000 damaged archives) found no crash and no leak.

### Changed
- Type annotations tightened so mypy is clean; `_fail` is `NoReturn`.

## [1.1.0.dev6] - 2026-12-04 (development milestone; not published)

Features; each has tests in `tests/test_features.py`.

### Added
- **Archive scanning:** `--archives` looks inside zip, jar, war, whl, nupkg, tar, tgz, tar.gz/bz2/xz files in a
  tree; an archive given directly is always opened. Read in memory (nothing extracted), bounded by member size,
  member count, total bytes and nesting depth (decompression-bomb safe). Corrupt or encrypted archives are reported,
  never fatal. Measured: a 32 MB zip of 3,516 files scans in 9.1 s with 65 MB peak memory.
- **Container image scanning:** a `docker save` tarball or OCI layout is detected and every layer file plus the image
  config (`ENV`, build commands) is scanned; whiteout markers are skipped. Findings read `app.tar!layer2!/app/.env`.
- `--since REF`: scan only the commits after REF, for fast pull-request checks. The reference is validated
  (unknown, empty or option-like values are an error; an empty value never silently means "everything").
- `aysal-scan verifiers [--json]`: every network request verification can make, with method and endpoint, built from
  the real checker classes. A test fails if any verifier that is on by default is not read-only.
- `aysal-scan rules [--json]`: every detection rule with severity and prefilter keywords.

### Notes
- Image support was tested with tarballs built to the Docker and OCI layout specifications, not with a real
  `docker save` (no Docker in the development sandbox). Please try it on a real image and report problems.

## [1.1.0.dev5] - 2026-12-04 (development milestone; not published)

Found by probing the tool with hostile input and by scanning a real 3,485-file tree (installed Python
packages); each item has a regression test in `tests/test_hardening.py`.

### Fixed
- **A 2 MB line could hang the scanner for minutes.** The database-URL rule was quadratic on repeated
  `postgres://a:` text (200 KB took over 3 s). Its pieces are now length-bounded; every rule is linear on 2 MB lines.
  This matters for scanning repositories you do not control.
- **AWS's published example key (`AKIAIOSFODNN7EXAMPLE`, and any value containing `EXAMPLE`) was reported as
  CRITICAL/HIGH.** It is now INFO, and `EXAMPLE` inside a generic value marks it a placeholder.
- **Generic-secret false positives:** `token = b64encode(x).decode()`, `private_key: PKCS7PrivateKeyTypes` and
  `private_key = SomeClass(` are no longer reported in source files (an unquoted identifier is a variable there),
  a call expression is never a secret value, and the word `secret:` inside an ARN no longer starts a match.
  Quoted literals, tokens inside URL strings, and `.env`/YAML values are still found.
  On the real tree this removed every MEDIUM-and-above false alarm (3 MEDIUM, 6 HIGH/CRITICAL).
- **A repository could hide its secrets with a malicious `AysalScanignore` and get a clean PASSED with no hint.**
  Hidden paths are now counted in the report, and an ignore file that hides `.env`, `id_rsa`, or ordinary source
  files produces an explicit warning that recommends `--no-ignore-file`.

### Added
- `--include-unreachable` (with `--full-history`): scans commits no branch reaches (deleted branch, force-push,
  reflog) via `git fsck`; findings only seen there are tagged `unreachable-commit`.
- AWS findings are tagged with the 12-digit account number decoded offline from the key id
  (`aws-account:581039954779`); it identifies which account to rotate the key in without any network call.
- **Keyword prefilter:** a rule runs on a file only if the file contains a literal every match of that rule must
  contain (derived from the regex, or hand-checked for 11 rules). 2.4x faster on the real tree
  (25.6 s to 10.6 s) with byte-identical findings; a test scans every provider sample both ways.

## [1.1.0.dev4] - 2026-12-04 (development milestone; not published)

Every item below was reproduced on dev3 before it was fixed and has a regression test in
`tests/test_gap_fixes.py`.

### Fixed
- **Secrets in `build/`, `dist/`, `vendor/`, `coverage/` and `.next/` were never scanned.** They are now
  scanned; findings inside are lowered one severity level and tagged `build-artifact`. Dependency and cache
  folders (`node_modules`, virtualenvs, `__pycache__`, `.cache` ...) are still skipped. A parent folder of the
  scan root that happens to be called `build` does not count. Applies to directory, single-file and history scans.
- **Database URLs whose password contains `@` were missed entirely** (`postgres://u:p@ss@host/db`): the password
  was cut at the first `@`, looked like a placeholder and was dropped. The password now ends at the last `@` of
  the authority. `aysal-scan fix` redacts the whole password.
- **UTF-16 / UTF-32 / UTF-8-BOM files were skipped as binary.** PowerShell's `>` writes UTF-16, so `.env` files made
  on Windows were invisible. A BOM now selects the encoding; BOM-less UTF-16 is recognised by its NUL pattern and
  printable text. Real binaries are still skipped.
- **An AWS key id was paired with its secret only when the secret had a known name** (`AWS_SECRET_ACCESS_KEY`), so
  `secret_key: ...` left a lone key id that could not be verified plus a separate entropy finding. The secret is
  now also found by shape and proximity (within two lines, 40 random base64 characters with mixed case and digits,
  not a hex digest). The duplicate entropy/generic finding for the same secret is removed.
- **`--write-baseline` saved only the findings displayed at the current `--min-severity`**, so lower findings
  failed later runs that used a lower `--fail-on`. It now records every finding.
- **The Slack webhook check broke the "read-only, only 200 means active" rule.** It POSTs, and any HTTP 400 counted
  as live. It is now off by default (`--verify-slack-webhooks` or `AYSAL_SCAN_VERIFY_SLACK_WEBHOOKS=1` turns it on),
  and only the exact `no_text` answer means live; other 400s are reported as unverified.
- **AWS admin detection trusted policy names.** A customer-managed or inline policy that allows every action on
  every resource is now recognised as administrator access (user, group and inline policies; read-only IAM `Get*`
  calls). Service-wide wildcards, `iam:PassRole` and conditional all-actions policies count as write access.
  A policy that cannot be read marks the permission list as incomplete.

### Changed
- Version is `1.1.0.dev4`. README, SECURITY.md and CONTRIBUTING.md describe the new behaviour.

## [1.1.0.dev3] - 2026-11-24 (development milestone; not published)

### Added
- **Baseline files** (`--baseline`, `--write-baseline`, `--prune-baseline`, `baseline =` in the config): accept
  known findings and alert only on new ones. Entries can carry a note and an expiry date (expired entries are
  reported again); stale entries are reported; baselined findings are not verified over the network. The file
  holds ids and masked metadata only.
- **`aysal-scan fix`**: replaces found secrets in the working tree (dry run unless `--apply`; refuses files
  with uncommitted changes or untracked files unless `--force`; never prints or backs up secrets; preserves
  line endings, file modes and unrelated bytes) and prints the revoke and history-rewrite steps.
  `--include-history` and `--write-replacements` prepare a `git filter-repo --replace-text` file (outside the
  repo, mode 0600).
- **23 new secret types** (Sentry, New Relic, Mailchimp, Mailgun, Square, Braintree, Atlassian, CircleCI,
  Terraform Cloud, Pulumi, Grafana, Groq, Replicate, OpenRouter, Perplexity, xAI, LangSmith, Pinecone, Discord
  bot, Dropbox, Airtable, Asana, Contentful) with provider-specific revoke guidance. A scan of 584 files of the
  Python standard library produced no hits from the new rules.
- **12 new read-only verifiers** (Groq, OpenRouter, Replicate, Mailgun, Mailchimp, Asana, CircleCI, Pulumi,
  Terraform Cloud, Discord, Airtable, Sentry) on a declarative base class that uses the shared status
  classifier. Mailchimp validates the key's data-centre suffix before it becomes part of a host name. They are
  not yet verified against the live APIs; `scripts/live_verify.py` knows them all.

## [1.1.0.dev2] - 2026-11-12 (development milestone; not published)

### Added
- **Inline suppression:** a line containing `aysal-scan:allow` is never reported. The Gitleaks
  (`gitleaks:allow`) and detect-secrets (`pragma: allowlist secret`) markers are honoured too, so existing
  code bases migrate without edits.
- **Encoded secrets:** base64 values are decoded (printable UTF-8 only, one level, bounded) and the line is
  rescanned with the decoded text, so Kubernetes `Secret` manifests, `Authorization: Basic ...` headers and
  similar are covered. Findings are tagged `decoded-base64`. A harmless encoded placeholder
  (`password: Y2hhbmdlbWU=`) is no longer reported.
- **Compliance mapping:** every finding carries `cwe` and `owasp` (CWE-798 / 259 / 321 / 522; OWASP Top 10
  2021 A02 / A07). SARIF rules carry GitHub's `external/cwe/...` tags; the Markdown report has a CWE column.
- `aysal-scan install-hook` / `uninstall-hook`: a git pre-commit hook (LF line endings, honours
  `core.hooksPath`, never overwrites a hook it did not write, backs up with `--force`, fails closed if the
  scanner is missing).
- Benchmark corpus **`realistic`** (structurally valid secrets: real generated RSA/EC/Ed25519 keys, a GCP
  service-account file with a real key, OpenAI keys with their marker, GitHub tokens with their checksum) and
  `--corpus` on the runner; optional extra `pip install aysal-scan[bench]`.
- Tests for the Anthropic, Hugging Face, GitLab and DigitalOcean verifiers and for Slack / SendGrid / Stripe
  branches (coverage 80% -> 87%).

- **Parallel directory scanning** (`--jobs N`, default automatic): large trees (300+ files) are scanned by
  worker processes. Results are identical to single-process scanning; if workers cannot start it falls back
  to one process and says so. Workers use the `spawn` start method (forking a process that runs a progress
  thread can deadlock).
- **Faster git history:** `--full-history` / `--commits` read history from one streaming `git log -p`
  instead of one diff per commit (needs git 2.31+; falls back to the previous implementation otherwise or
  with `AYSAL_SCAN_GIT_BACKEND=gitpython`). Both backends are tested to return identical findings.
- `scripts/live_verify.py` and `docs/LIVE_VERIFICATION.md`: check every verifier against the real provider
  API with your own free throwaway credentials (credentials come from environment variables and are never
  printed).

### Fixed
- **Crash when output is piped or redirected on Windows.** Python encodes piped output with the legacy code
  page (cp1252), which cannot represent the check mark, box and emoji characters in reports, so the scan died
  with `UnicodeEncodeError`. A pre-commit hook run by an editor that captures its output then blocked every
  commit, even clean ones. Each stream now keeps its own encoding and only the characters it cannot encode are
  replaced with readable ASCII (`OK`, `X`, `!`); Rich switches to ASCII boxes on such streams. UTF-8 streams are
  unchanged, and file names containing invalid bytes no longer crash UTF-8 output either.
- An unexpected internal error used to exit with code 1, indistinguishable from "secrets found". The console
  command now exits **2** ("the scan could not run") with a one-line message; `AYSAL_SCAN_DEBUG=1` shows the
  traceback. `Ctrl+C` exits 130.
- A directory whose entries can be listed but not inspected crashed the whole scan with `PermissionError`;
  such files are now counted as unreadable and reported.
- "Last N commits" used a different commit order than the history scan on merge-heavy repositories; both now
  use topological order.

### Changed
- Report JSON `schema_version` is now `1.1` (additive fields only).
- Versioning: the project now uses `1.1.0.devN` development milestones. Nothing in this series is published.
- README states the development status honestly and documents installing from `main` and using the CLI in CI
  (the packaged Action image is rebuilt only on release).
- Benchmark adapters for Gitleaks 8.30.1 and TruffleHog 3.99.8 are now verified.

## [1.1.0.dev1] - 2026-10-21 (development milestone; not published)

A ground-up hardening release. Every item below was reproduced against 1.0.2 before being fixed,
and has a regression test.

### Breaking / behaviour changes
- **Exit code 2** now means "the scan could not run" (missing path, not a git repository, invalid
  option or config, clone failure). Previously these printed "No secrets found" and exited 0.
- `--report json|sarif|markdown` print to **stdout** when `-o` is not given (previously SARIF wrote
  a default file). Progress and status messages go to **stderr**.
- Invalid `--report` / `--min-severity` values are errors instead of silently falling back.
- Credentials verified **revoked** are lowered to `LOW`; verified **live + admin** become `CRITICAL`.
  A JWT is never reported "active" (its signature cannot be verified); expired and public `anon`
  JWTs become `LOW`; live Stripe **test** keys stay `LOW`.
- **Finding ids changed** for private keys (now the key body, not the header), GCP service accounts
  (now key id + email), and entropy findings (the `NAME=` prefix is no longer hashed). Existing
  `--allow-list` entries and SARIF baselines for those findings must be regenerated.
- History findings point at the commit that **introduced** the secret; later occurrences are listed
  as extra locations. `--full-history` now scans **every ref**, not only HEAD.
- `AysalScanignore` uses real gitignore semantics (`pathspec`): negation, `**`, anchoring.
- The `INFO`/entropy noise inside PEM blocks, and the secret half of paired AWS/Twilio credentials,
  are no longer reported as separate findings.
- The GitHub Action image now runs as root (a GitHub requirement) and reads its inputs correctly.

### Added
- **Risk score** (0-100) with listed factors, `in_head` (still present at HEAD) and exposure age.
- ~20 new detectors: Anthropic, Hugging Face, GitLab, DigitalOcean, Docker Hub, Shopify, Telegram,
  Databricks, Postman, Linear, Notion, PlanetScale, Supabase, Google OAuth secrets, age keys, Stripe
  restricted keys, Slack user/app tokens, AWS temporary keys, extra GitHub token types, DSA / encrypted
  / PGP private keys, Heroku `HRKU-` tokens.
- Verifiers for Anthropic, Hugging Face, GitLab and DigitalOcean on a strict shared HTTP classifier.
- `--fail-on`, `--config` (`aysal-scan.toml` with custom rules), `--ignore-file`, `--no-ignore-file`,
  `--max-file-size`, `--max-time`, `--output-markdown`, `--report markdown`, `AYSAL_SCAN_NO_VERIFY`.
- Provider-specific remediation text for every secret type.
- Scan-quality reporting: skipped / unreadable / oversized files and partial history appear as warnings.
- SARIF: repo-relative paths, static rule metadata, GitHub `security-severity`, `partialFingerprints`.
- `benchmarks/` labelled corpus + precision/recall runner; `SECURITY.md` with the threat model.
- Windows + Linux, Python 3.11 + 3.12 CI matrix; coverage gate raised to 80%.

### Fixed - security
- Terminal output injection: a crafted JWT claim or file name could crash the scan, render a
  clickable link, or spoof a green "PASSED". All untrusted text is escaped; JWT claims are sanitised.
- HTML report summary fields are escaped.
- Symlinks are no longer followed out of the scanned tree.
- A repository's own `AysalScanignore` can be disabled for untrusted repos.
- Non-OpenAI keys (e.g. Anthropic) were sent to `api.openai.com`; the `sk-` rule is now bounded.
- The Slack webhook checker can only contact `hooks.slack.com`.
- Reports no longer contain the local scan path; id hashes can be salted (`AYSAL_SCAN_ID_SALT`).

### Fixed - correctness
- OpenAI, Stripe, npm, SendGrid, Twilio, GitHub and Slack treated HTTP 403/429/5xx as an active key.
  Only a real 200 is "active"; transient errors are retried and reported as unverified.
- Stripe test keys were reported as LIVE and escalated to HIGH.
- Google checker accepted invalid keys (Maps answers HTTP 200 + `REQUEST_DENIED`).
- AWS: real boto3 timeouts (was 60 s), exact `AdministratorAccess` match, root credentials,
  partial IAM results kept, temporary `ASIA` keys no longer misreported as revoked.
- GCP service-account JSON never reached its checker; every service-account file shared one id.
  Distinct private keys shared one id (header-only fingerprint).
- Verification delay was quadratic (50 findings ~ 3.5 min offline); now per-provider throttling.
- `--staged` ignored the skip rules and `AysalScanignore`, failed from sub-directories and on
  non-ASCII file names, and scanned unchanged lines. History line numbers were relative to the
  added-lines blob; merged secrets were attributed to the merge commit.
- Lock files (`package-lock.json`, `pnpm-lock.yaml`) were scanned; `logs/`, `bin/`, `env/`, `tmp/`
  were skipped; skip fragments matched by substring; single-file scans of anything under `tmp/`,
  `build/`, `output/`... returned nothing.
- AKIA keys matched inside longer tokens; DB URL placeholders were HIGH and `redis://:pw@` was missed;
  code references (`process.env.X`) matched the Azure rule.
- GitHub Action ignored all its inputs (dash drops `INPUT_MIN-SEVERITY`); non-ASCII/UTF-8-BOM ignore
  files broke the first pattern; HTML "Copy ID" reverted to "Copy".
- Release workflows could publish untested code and moved Docker `latest` for any tag; they now
  require passing tests and `tag == v<version>`.

### Performance
- Directory walking prunes skipped directories (60,000 files under `node_modules`: 4.4 s -> 0.3 s).

---

## [1.0.1] — 2026-06-19

Patch fixes folded into the v1.0.0 release tag (package version bumped
to 1.0.1 because 1.0.0 was already published to PyPI before these fixes
landed - PyPI never allows reusing a version number).

### Fixed
- JWT tokens were producing up to 4 findings instead of 1 — the entropy
  fallback's tokenizer split JWTs on their dot separators, and the
  resulting fragments didn't match the JWT pattern in isolation. Fixed
  with span-overlap detection between named-pattern matches and entropy
  tokens on the same line.
- Slack bot token regex required exactly 11-digit ID segments; real
  tokens vary 6-14 digits per segment and were silently missed.
- `AysalScanignore` didn't cover `tests/conftest.py`,
  `tests/test_blast_radius.py`, or `tests/test_blast_radius_checkers.py`,
  causing the tool to flag its own test fixtures on self-scan.
- Removed unused `PyGithub` dependency — never imported anywhere in the
  codebase.

---

## [1.0.0] — 2026-06-19

First production-ready release. Builds on 0.1.0 with critical correctness
fixes, expanded test coverage, and several new capabilities identified
during a full production-readiness review.

### Added
- SARIF 2.1.0 output format for GitHub Security tab integration (`--report sarif`)
- SARIF baseline suppression (`--sarif-baseline`) — previously-seen findings are
  marked `unchanged` instead of re-alerting on every scan
- `--output-json` and `--output-sarif` flags — produce multiple report formats in a single scan
- `--allow-list` flag — suppress known findings by ID (comma-separated finding IDs)
- `--verbose` / `-V` flag — shows per-finding blast radius debug info (check_performed, is_active)
- GCP Service Account JSON detection (CRITICAL severity, auto-detected by JSON structure)
- Azure Client Secret detection (HIGH severity, context-aware pattern)
- Stripe test key detection — `sk_test_` (LOW) and `pk_test_` (INFO)
- Retry with exponential backoff on blast radius HTTP calls (handles 429, 5xx, timeouts)
- Time budget (120s) on git history enumeration — full-history scans on very large
  repos now degrade gracefully instead of hanging indefinitely
- Partial-history warning — `--commits N` now warns when older commits were skipped
- Interactive HTML report — collapsible findings, severity filter, copy-to-clipboard
  for masked secrets and finding IDs
- `tests/conftest.py` — shared pytest fixtures for fake git repos, secret content, and mock HTTP responses
- `tests/test_blast_radius_checkers.py` — full test coverage for AWS, Azure, Generic,
  Google, Heroku, JWT, PyPI, SendGrid, Slack, Slack Webhook, Twilio checkers, and the
  retry/backoff logic in `base.py`
- Coverage gate — CI fails if coverage drops below 60%
- `CONTRIBUTING.md` — full contributor guide including how to add new secret types
- GitHub issue templates for bug reports and feature requests
- `LICENSE` — MIT
- `GCPServiceAccountChecker` blast radius checker
- `AzureChecker` blast radius checker

### Changed
- `action.yml` now pulls the pre-built GHCR image (`docker://ghcr.io/rolex-1905/aysal-scan:latest`)
  instead of rebuilding the Dockerfile on every Action run
- AWS checker now enumerates group-attached and inline IAM policies in addition to
  directly-attached user policies — previously a key with `AdministratorAccess`
  granted via group membership was reported as "could not enumerate"
- Blast radius checks now run with a staggered start (0.5s apart) and `max_workers=3`
  instead of firing all checks simultaneously, reducing 429 rate-limit responses
  from providers like GitHub
- GENERIC pattern now requires a minimum entropy floor and an expanded dummy-value
  list, eliminating false positives on `.env` values like `localhost`, `development`, `production`
- `questionary` moved to optional dependency — install with `pip install aysal-scan[ui]`
- `__version__` now reads from package metadata via `importlib.metadata` — `pyproject.toml` is the single source of truth
- `entrypoint.sh` rewritten — single scan pass produces HTML + JSON + SARIF simultaneously (was two separate scans)
- CI workflow split into two jobs — `test` (pytest + coverage) and `secret-scan` (self-scan)
- `BaseChecker` extended with `check_with_retry()` — all blast radius checks use it automatically
- Retry detection in `base.py` now matches on the literal `"HTTP {code}"` substring
  instead of a bare status-code string, preventing false retries on unrelated
  error text that happens to contain a number like "500"
- `ui()` rescan loop now resolves (clones) the target once and reuses it across
  "Rescan same target" — previously it re-cloned remote repos on every iteration

### Fixed
- `yourusername` placeholder replaced with `Rolex-1905` in README and action.yml
- Copyright year corrected to 2026
- Duplicate `run_blast_radius` function removed from `blast_radius/__init__.py`
- `test_scan_commits_finds_secret` missing `self` parameter in `TestScanCommits`
- `scan_commits` (git history scanning) now applies the same skip rules as directory
  scanning — previously committed `node_modules/`, lock files, and other ignored
  paths were scanned in full git history, producing large numbers of false positives
- `scan_commits` now loads `AysalScanignore` patterns for its own target instead of
  inheriting stale ignore-pattern state left over from a previous scan in the same
  process — a thread-local cache leak that could cause legitimate findings to be
  silently skipped

---

## [0.1.0] — 2026-06-18

### Added
- Initial release
- Regex-based detection for 17 secret types
- Shannon entropy analysis for high-entropy string detection
- Git history, staged changes, and commit scanning
- Deduplication — same secret in N commits reported once with all locations
- Blast radius engine — 13 provider-specific checkers running concurrently
- AWS IAM check via `sts:GetCallerIdentity`
- GitHub token scope and repo access check
- OpenAI key validation
- Stripe live key balance check
- Slack bot token `auth.test` check
- Slack webhook probe
- Twilio account status check
- SendGrid scope list
- npm `whoami` check
- PyPI token check
- Heroku account check
- Google API key probe
- JWT decode and expiry check
- Generic high-entropy fallback checker
- Terminal reporter with Rich formatting
- JSON reporter for CI pipelines
- HTML report for GitHub Actions artifacts
- GitHub Action (`action.yml`) with Docker support
- Interactive UI mode (`aysal-scan ui`) powered by questionary
- GitHub URL auto-clone — scan any public repo directly
- `AysalScanignore` support (same syntax as `.gitignore`)
- Pre-commit hook support
- Exit code 1 on CRITICAL or HIGH findings (CI/CD compatible)
- `--no-fail`, `--no-blast-radius`, `--min-severity` flags

---

[Unreleased]: https://github.com/Rolex-1905/aysal-scan/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Rolex-1905/aysal-scan/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/Rolex-1905/aysal-scan/releases/tag/v0.1.0