# Changelog

All notable changes to CredVault. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.1]

### Fixed

- A `.cmd` or `.bat` launch target stays pinned until the child exits. `cmd.exe` reads a batch file line by line while it runs, so releasing the pin at start left it open to change after verification.
- Credentials start unchecked, so a launch injects only the credentials you check. Add, edit and remove keep the current checks, including none checked; before, an empty selection rechecked every credential on reload.

### Added

- `build/release.ps1` builds, signs and packages a self-contained `win-x64` release, with its SHA-256.
- CI: a gitleaks secret scan over the whole history, and a Windows build and test run on GitHub.
- `SECURITY.md` with private vulnerability reporting, an MIT `LICENSE`, Dependabot for NuGet and GitHub Actions, and a gitleaks pre-commit hook.
- `docs/development.md`: build, tests, release and CI.

### Changed

- The README is rewritten around a quickstart with a worked example.
- The executable carries its release version.
- Test dependencies: Microsoft.NET.Test.Sdk 18.12.0, coverlet.collector 10.1.1, xunit.runner.visualstudio 4.0.1.

## [1.0.0]

First release: credentials stored in the Windows Credential Manager under `CredVault:` and injected into one child process, with output redaction, command-line secret rejection, name validation, a restricted executable search, and a pinned, verified launch.

[Unreleased]: https://github.com/heidrickla/CredVault/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/heidrickla/CredVault/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/heidrickla/CredVault/releases/tag/v1.0.0
