# Changelog

## [1.0.0] - 2026-12-15
### Added
- Global `--version` (`-v`) flag.
- Batch password audit mode (`check --file`) for line-by-line text file analysis.
- File export support (`--output` / `-o`) on `generate` and `passphrase` subcommands.

## [0.5.0] - 2026-12-14
### Added
- `--exclude-ambiguous` flag to omit lookalike characters (`0`, `O`, `1`, `l`, `I`).
- Structured `--json` output across `check`, `generate`, and `passphrase`.

## [0.4.0] - 2026-12-13
### Added
- Actionable password strength improvement suggestions in `check`.
- Memorable `passphrase` subcommand with customizable word count and separator.

## [0.3.0] - 2026-12-12
### Added
- Common leaked password detection warning.
- Batch password generation via `--count` (`-c`).

## [0.2.0] - 2026-12-11
### Added
- Brute-force crack-time estimator at $10^{10}$ guesses/second.
- Alphanumeric-only generation via `--no-symbols`.

## [0.1.0] - 2026-12-10
### Added
- Initial CLI release with `check` entropy analyzer and `generate` CSPRNG password generator.