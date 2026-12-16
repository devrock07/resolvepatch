# Changelog

## Unreleased

- Document existing Resolve 21 support and the limited 21.1.0.14 patch-run validation.
- Add the Resolve 21.2 render-guard signature variant while keeping the 21.0/21.1 pattern fallback.
- Report the failing patch index, name, and match count instead of a generic signature error.
- Show results in a message box when launched standalone and log failures to `%TEMP%\resolvepatch-error.log`.
- Replace the single `Resolve.exe.bak` slot with non-overwriting versioned backups (`Resolve.exe.<version>.bak`, then numeric suffixes) so upgrading or re-patching is no longer blocked by an existing backup.
- Accept explicit executable paths and offer `--dry-run` / `--help`.
- Refuse unsupported major versions and abort on missing or ambiguous required signatures.
- Resolve signed relative-call displacements with checked arithmetic and validate the function search window.
- Preserve existing backups, use meaningful process exit codes, and propagate configuration errors.
- Configure the user environment with a writable registry handle and an absolute license path.
- Parse quoted file-association commands without unchecked string slicing.
- Document nightly Rust and add regression coverage for failure-prone helpers.
