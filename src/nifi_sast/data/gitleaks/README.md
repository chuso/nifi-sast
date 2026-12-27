# Gitleaks patterns

`gitleaks.toml` is the default configuration of [Gitleaks](https://github.com/gitleaks/gitleaks),
copied without changes. SECR-01 uses its patterns, as explained in
[ADR 0011](../../../../docs/adr/0011-credential-detection.md).

- **Version:** 8.30.1
- **Source:** <https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml>
- **License:** MIT, in [`LICENSE`](LICENSE)

Do not edit `gitleaks.toml`. A test checks its SHA-256.

## How to update

1. Replace `gitleaks.toml` and `LICENSE` with the files of the new version:

   ```bash
   version=8.30.1
   base=https://raw.githubusercontent.com/gitleaks/gitleaks/v$version
   curl -sSfL "$base/config/gitleaks.toml" -o src/nifi_sast/data/gitleaks/gitleaks.toml
   curl -sSfL "$base/LICENSE" -o src/nifi_sast/data/gitleaks/LICENSE
   ```

2. Update the version in this file and in ADR 0011.
3. Update the SHA-256 and the number of patterns in `tests/unit/test_gitleaks.py`.
4. Run the tests, and compare the results with those of the new version of Gitleaks.
