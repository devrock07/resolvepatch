use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

use coolfindpattern::pattern;
use pelite::pe::Pe;
use simplelog::Config;
use windows_registry::CURRENT_USER;

// ========================================================================
// v21 DIALOG BYPASS — the missing piece!
// ========================================================================
// In Resolve 21, Blackmagic added a new license-check chain function that
// shows the "License Key / Blackmagic Cloud ID" chooser dialog at startup.
// This function was discovered via Frida dynamic analysis. The original
// unknowntrojan Rust patcher doesn't know about it (designed for v20).
//
// The fix: find the function prologue + the first license-valid branch, and force
// it down the early-exit success path so the function always reports a valid
// license and never reaches the dialog construction code. The branch opcode and
// offset differ between v21.0.0 (JNE -> JMP) and v21.0.4+ (JE -> NOP NOP).
fn patch_v21_dialog(data: &mut [u8]) -> Result<(), PatchError> {
    // DaVinci Resolve 21.0.4+ recompiled the license-check chain function, so the
    // original v21.0.0 "Beta 3" pattern no longer matches. The v21.0.4 function
    // reads a license-valid flag byte and either returns 1 (valid) or falls into the
    // "Checking Licenses" box + activation dialog:
    //
    //   40 53                push rbx
    //   48 81 EC 80 00 00 00 sub  rsp, 0x80
    //   E8 ?? ?? ?? ??       call license-flag getter
    //   84 C0                test al, al
    //   74 0B                je   +0xb   (flag == 0 -> dialog path)
    //   B0 01                mov  al, 1   (return "licensed")
    //   48 81 C4 80 00 00 00 add  rsp, 0x80
    //   5B C3                pop  rbx; ret
    //
    // Turning the JE (74 0B) into NOP NOP makes the function always return 1,
    // never reaching the dialog path.
    let occs: Vec<usize> = coolfindpattern::PatternSearcher::new(
        &data,
        pattern!(
            0x40, 0x53, 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00, 0xE8, _, _, _, _, 0x84, 0xC0,
            0x74, 0x0B, 0xB0, 0x01, 0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00, 0x5B, 0xC3
        ),
    )
    .collect();

    match occs.len() {
        1 => {
            let addr = occs[0];
            log::info!(
                "v21 dialog bypass (v21.0.4+): patching at offset 0x{:08X}",
                addr
            );
            data[addr + 16] = 0x90; // NOP (was JE)
            data[addr + 17] = 0x90; // NOP
            Ok(())
        }
        0 => patch_v21_dialog_v2100(data),
        n => {
            log::warn!("v21 dialog bypass: v21.0.4+ pattern matched {n} times — skipping");
            Err(PatchError::SignatureOccurrenceMismatch(n))
        }
    }
}

/// Legacy v21.0.0 "Beta 3" pattern from resolvepatch_v2.py.
/// It has two extra bytes (33 C9 = xor ecx,ecx) compared to the original v21 pattern,
/// which shifts the JNE (0F 85) to offset 24 instead of 22.
fn patch_v21_dialog_v2100(data: &mut [u8]) -> Result<(), PatchError> {
    let searcher = coolfindpattern::PatternSearcher::new(
        &data,
        pattern!(
            0x48, 0x89, 0x5C, 0x24, 0x10, 0x57, 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00, 0x33,
            0xDB, 0x33, 0xC9, 0xE8, _, _, _, _, 0x84, 0xC0, 0x0F, 0x85, _, _, _, _
        ),
    );

    let occs: Vec<usize> = searcher.collect();

    match occs.len() {
        0 => Err(PatchError::NoSignatureFound),
        1 => {
            let addr = occs[0];
            // Replace bytes 24-25 (0F 85 = JNE) with (90 E9 = NOP + JMP)
            // Bytes 26-29 (the rel32 displacement) are left intact,
            // so the JMP lands exactly where the JNE would have.
            log::info!(
                "v21 dialog bypass (v21.0.0): patching at offset 0x{:08X}",
                addr
            );
            data[addr + 24] = 0x90; // NOP
            data[addr + 25] = 0xE9; // JMP rel32
            // bytes 26..30 stay as-is (original displacement)
            Ok(())
        }
        n => {
            log::warn!("v21 dialog bypass: pattern matched {} times — skipping", n);
            Err(PatchError::SignatureOccurrenceMismatch(n))
        }
    }
}

// ========================================================================
// patch_4func — Dolby Vision license validator
// ========================================================================
fn patch_4func(data: &mut [u8]) -> Result<(), PatchError> {
    let addr = {
        let searcher = coolfindpattern::PatternSearcher::new(
            &data,
            pattern!(
                0xE8, _, _, _, _, 0x88, 0x83, _, _, _, _, 0x48, 0x8D, 0x4C, 0x24, _, 0xFF, 0x15
            ),
        );

        let occs: Vec<usize> = searcher.collect();

        match occs.len() {
            1 => {}
            _ => return Err(PatchError::ComplexFuncPatchFailed),
        }

        let call_addr = occs.get(0).unwrap();

        // resolve relative call
        let bytes = [
            data[call_addr + 1],
            data[call_addr + 2],
            data[call_addr + 3],
            data[call_addr + 4],
        ];

        relative_target(*call_addr, i32::from_le_bytes(bytes), data.len())?
    };

    // v21 FIX: In Resolve 21, Blackmagic added 3 extra Dolby Vision license
    // checks for inner1. Indices [0,1,2,3] all jump to the same fail-block.
    // Indices [4,5] are normal program logic — DO NOT touch.
    // Inner2 stays the same as v20: indices [0,1,2] are license checks,
    // index [3] has different context (0x48 prefix = different instruction).
    const LOCAL_PATCHES: &'static [(&'static [Option<u8>], &'static [u8], &'static [usize])] = &[
        (
            pattern!(0x84, 0xC0, 0x0F, 0x84),
            &[0x84, 0xC0, 0x0F, 0x85],
            &[0, 1, 2, 3],
        ),
        (
            pattern!(0x85, 0xDB, 0x0F, 0x84),
            &[0x85, 0xDB, 0x0F, 0x85],
            &[0, 1, 2],
        ),
    ];

    let end = addr
        .checked_add(0x1000)
        .filter(|end| *end <= data.len())
        .ok_or(PatchError::ComplexFuncPatchFailed)?;
    for (pat, repl, idxs) in LOCAL_PATCHES {
        let searcher = coolfindpattern::PatternSearcher::new(&data[addr..end], pat);

        let occs: Vec<usize> = searcher.collect();

        for idx in *idxs {
            let Some(x) = occs.get(*idx) else {
                return Err(PatchError::ComplexFuncPatchFailed);
            };

            data[addr + x..addr + x + repl.len()].copy_from_slice(repl);
        }
    }

    Ok(())
}

fn relative_target(call: usize, displacement: i32, len: usize) -> Result<usize, PatchError> {
    call.checked_add(5)
        .and_then(|next| next.checked_add_signed(displacement as isize))
        .filter(|target| *target < len)
        .ok_or(PatchError::ComplexFuncPatchFailed)
}

// ========================================================================
// Patch tables (from unknowntrojan — render guards & timer mines)
// ========================================================================

type BytePattern = &'static [Option<u8>];

struct PatchSpec {
    name: &'static str,
    variants: &'static [BytePattern],
    replacement: &'static [u8],
}

const PATCHES_OLD: &'static [PatchSpec] = &[
    PatchSpec {
        name: "legacy render guard 0",
        variants: &[pattern!(
            0x0F, 0x84, _, _, _, _, 0xE8, _, _, _, _, 0x33, 0xD2, 0x48, 0x8B, 0xC8, 0xE8, _, _, _,
            _, 0x84, 0xC0, 0x0F, 0x85
        )],
        replacement: &[0x90, 0xE9],
    },
    PatchSpec {
        name: "legacy render guard 1",
        variants: &[pattern!(
            0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x89, 0x51, 0x20, 0x48, 0x8B, 0xD9, 0xC6, 0x41,
            0x24, 0x00, 0x83, 0xEA, 0x01, 0x74
        )],
        replacement: &[0xB0, 0x01, 0xC3],
    },
];

const PATCHES_20: &'static [PatchSpec] = &[
    PatchSpec {
        name: "render guard 0",
        variants: &[pattern!(
            0x74, _, 0x48, 0x8B, 0x44, 0x24, _, 0x8B, 0x4C, 0x24, _, 0x89, 0x48, _, 0x33, 0xC0,
            0xEB, _, 0x48, 0x8B, 0x44, 0x24
        )],
        replacement: &[0xEB],
    },
    PatchSpec {
        name: "render guard 1",
        variants: &[pattern!(
            0x74, _, 0x48, 0x8B, 0x44, 0x24, _, 0x8B, 0x4C, 0x24, _, 0x89, 0x48, _, 0x33, 0xC0,
            0xEB, _, 0xB8, 0x01, 0x00, 0x00, 0x00
        )],
        replacement: &[0xEB],
    },
    PatchSpec {
        name: "render guard 2",
        // v21 FIX: Use NOP + JMP preserving original rel32 offset instead
        // of hardcoded 0xA4.
        variants: &[pattern!(
            0x0F, 0x84, _, _, _, _, 0xFF, 0x15, _, _, _, _, 0x83, 0xF8, 0x02, 0x75
        )],
        replacement: &[0x90, 0xE9],
    },
    PatchSpec {
        name: "render guard 3",
        variants: &[pattern!(
            0x84, 0xC0, 0x0F, 0x84, _, _, _, _, 0xE8, _, _, _, _, 0x48, 0x8B, 0xC8, 0xE8, _, _, _,
            _, 0x84, 0xC0, 0x0F, 0x85, _, _, _, _, 0xE8
        )],
        replacement: &[0xB0, 0x01],
    },
    PatchSpec {
        name: "render guard 4",
        // Resolve 21.2 changed `mov dword ptr [rsp+??], 0` (C7 44 24 ?? 00 00 00 00)
        // into `xor edi, edi; mov dword ptr [rsp+??], edi` (33 FF 89 7C 24 ??).
        variants: &[
            pattern!(
                0x84, 0xC0, 0x0F, 0x85, _, _, _, _, 0xE8, _, _, _, _, 0x48, 0x8B, 0xD0, 0xC7, 0x44,
                0x24, _, 0x00, 0x00, 0x00, 0x00
            ),
            pattern!(
                0x84, 0xC0, 0x0F, 0x85, _, _, _, _, 0xE8, _, _, _, _, 0x48, 0x8B, 0xD0, 0x33, 0xFF,
                0x89, 0x7C, 0x24, _
            ),
        ],
        replacement: &[0xB0, 0x01],
    },
];

/// `RLM_LICENSE=blackmagic.lic`
const LIC_FILE: &'static str = r#"LICENSE blackmagic davinciresolvestudio 999999 permanent uncounted
  hostid=ANY issuer=ANY customer=ANY issued=14-Aug-2025
  akey=0000-0000-0000-0000-0000 _ck=00 sig="00""#;

fn configure_license_file(path: &str) -> Result<(), PatchError> {
    let mut path = PathBuf::from_str(path).map_err(|_| PatchError::LicenseFileError)?;

    path.set_file_name("blackmagic.lic");

    std::fs::write(&path, LIC_FILE).map_err(|_| PatchError::LicenseFileError)?;

    let absolute = std::path::absolute(&path).map_err(|_| PatchError::LicenseFileError)?;
    let value = absolute.to_str().ok_or(PatchError::LicenseFileError)?;
    // create() opens with write access; open() is read-only in windows-registry.
    let key = CURRENT_USER
        .create("Environment")
        .map_err(|_| PatchError::LicenseFileError)?;
    key.set_string("RLM_LICENSE", value).map_err(|e| {
        log::error!("failed to set user RLM_LICENSE: {e}");
        PatchError::LicenseFileError
    })?;
    log::info!("User RLM_LICENSE set. Sign out and back in before launching Resolve.");
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum PatchError {
    #[error("Resolve could not be located.")]
    ResolveNotFound,
    #[error("A pattern that should only be present once was instead present {0} times.")]
    SignatureOccurrenceMismatch(usize),
    #[error(
        "patch[{index}] ({name}): no signature match; this Resolve build is unsupported or the file is already patched."
    )]
    SignatureMissing { index: usize, name: &'static str },
    #[error("patch[{index}] ({name}): expected exactly one signature match, found {occurrences}.")]
    SignatureOccurrenceMismatchAt {
        index: usize,
        name: &'static str,
        occurrences: usize,
    },
    #[error("This version of Resolve is either not compatible or was already patched.")]
    NoSignatureFound,
    #[error("Unable to create backup next to Resolve.exe.")]
    BackupFailed,
    #[error("Unable to write patched Resolve.exe back.")]
    WriteFailed,
    #[error("Failed to parse PE header for main executable.")]
    InvalidPE,
    #[error(
        "Executable was modified, but license configuration failed; the backup is available for recovery."
    )]
    LicenseFileError,
    #[error("Could not patch complex function.")]
    ComplexFuncPatchFailed,
    #[error("Unsupported Resolve major version: {0} (expected 18 through 21).")]
    UnsupportedVersion(u16),
    #[error("Usage: resolvepatch [--dry-run] [path-to-Resolve.exe]")]
    InvalidArguments,
}

fn determine_version(data: &[u8]) -> Result<(u16, u16, u16), PatchError> {
    let file = pelite::pe64::PeFile::from_bytes(data).map_err(|_| PatchError::InvalidPE)?;

    let version = file
        .resources()
        .map_err(|_| PatchError::InvalidPE)?
        .version_info()
        .map_err(|_| PatchError::InvalidPE)?
        .fixed()
        .ok_or(PatchError::InvalidPE)?
        .dwFileVersion;

    Ok((version.Major, version.Minor, version.Patch))
}

fn patch(resolve_path: &str, dry_run: bool) -> Result<(), PatchError> {
    let Ok(mut data) = std::fs::read(resolve_path) else {
        Err(PatchError::ResolveNotFound)?
    };

    let version = determine_version(&data)?;
    log::info!(
        "detected version: {}.{}.{}",
        version.0,
        version.1,
        version.2
    );
    if !(18..=21).contains(&version.0) {
        return Err(PatchError::UnsupportedVersion(version.0));
    }

    // STEP 1: v21 dialog bypass (new — not in original unknowntrojan code)
    if version.0 >= 21 {
        log::info!("applying v21 dialog bypass...");
        patch_v21_dialog(&mut data)?;
        log::info!("v21 dialog bypass: OK");
    }

    // STEP 2: render guard patches (unknowntrojan's 5 signatures)
    let patches = match version.0 {
        0..18 => {
            log::warn!("version too old, attempting PATCHES_OLD");
            PATCHES_OLD
        }
        18 | 19 => {
            if version.0 == 18 && version.1 == 6 && version.2 > 2 {
                log::warn!("This version of Resolve is unsupported.")
            }
            PATCHES_OLD
        }
        20 => PATCHES_20,
        21..=u16::MAX => {
            log::info!("v21+: applying PATCHES_20 render guards");
            PATCHES_20
        }
    };

    let mut patched = false;

    for (i, spec) in patches.iter().enumerate() {
        let mut occs = Vec::new();
        for variant in spec.variants {
            let searcher = coolfindpattern::PatternSearcher::new(&data, variant);
            let variant_occs: Vec<usize> = searcher.collect();
            if variant_occs.len() > 1 {
                return Err(PatchError::SignatureOccurrenceMismatchAt {
                    index: i,
                    name: spec.name,
                    occurrences: variant_occs.len(),
                });
            }
            occs.extend(variant_occs);
        }

        match occs.as_slice() {
            [] => {
                return Err(PatchError::SignatureMissing {
                    index: i,
                    name: spec.name,
                });
            }
            [addr] => {
                let addr = *addr;
                log::info!(
                    "patch[{}] ({}): applying at offset 0x{:08X}",
                    i,
                    spec.name,
                    addr
                );
                data[addr..addr + spec.replacement.len()].copy_from_slice(spec.replacement);
                patched = true;
            }
            _ => {
                return Err(PatchError::SignatureOccurrenceMismatchAt {
                    index: i,
                    name: spec.name,
                    occurrences: occs.len(),
                });
            }
        }
    }

    // STEP 3: Dolby Vision fix (patch_4func)
    if version.0 >= 20 {
        log::info!("applying patch_4func (Dolby Vision)...");
        patch_4func(&mut data)?;
        log::info!("patch_4func: OK");
    }

    if !patched {
        Err(PatchError::NoSignatureFound)?
    }

    if dry_run {
        log::info!("Dry run passed; no files or environment settings changed.");
        return Ok(());
    }

    let backup_path = create_backup(Path::new(resolve_path), version)?;
    log::info!("backup written to: {}", backup_path.display());

    let Ok(_) = std::fs::write(resolve_path, data) else {
        Err(PatchError::WriteFailed)?
    };

    configure_license_file(resolve_path)?;

    Ok(())
}

fn create_backup(path: &Path, version: (u16, u16, u16)) -> Result<PathBuf, PatchError> {
    let mut source = std::fs::File::open(path).map_err(|_| PatchError::BackupFailed)?;

    // Keep every backup: Resolve.exe.<major>.<minor>.<patch>.bak, then .1, .2, ...
    // Existing files (including a legacy Resolve.exe.bak and symlinks) are never
    // overwritten because create_new fails if the candidate path already exists.
    let mut base = path.as_os_str().to_os_string();
    base.push(format!(".{}.{}.{}", version.0, version.1, version.2));

    let mut suffix = 0u64;
    loop {
        let mut name = base.clone();
        if suffix > 0 {
            name.push(format!(".{suffix}"));
        }
        name.push(".bak");
        let backup_path = PathBuf::from(name);
        let mut backup = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup_path)
        {
            Ok(backup) => backup,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                suffix += 1;
                continue;
            }
            Err(error) => {
                log::error!("unable to create backup {}: {error}", backup_path.display());
                return Err(PatchError::BackupFailed);
            }
        };
        if let Err(error) = std::io::copy(&mut source, &mut backup)
            .and_then(|_| backup.flush())
            .and_then(|_| backup.sync_all())
        {
            log::error!("unable to write backup {}: {error}", backup_path.display());
            drop(backup);
            let _ = std::fs::remove_file(&backup_path);
            return Err(PatchError::BackupFailed);
        }
        return Ok(backup_path);
    }
}

#[cfg(windows)]
mod windows_ui {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(lpc_pids: *mut u32, lpdwprocesscount: u32) -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }

    /// True when the process owns its console alone, as happens when the
    /// executable is double-clicked and a fresh console window is created.
    /// When started from an existing terminal, the shell is also attached.
    pub fn launched_standalone() -> bool {
        let mut pids = [0u32; 2];
        let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
        count == 1
    }

    pub fn message_box(title: &str, message: &str, is_error: bool) {
        fn wide(value: &str) -> Vec<u16> {
            OsStr::new(value)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        }

        let text = wide(message);
        let caption = wide(title);
        let flags = if is_error { 0x10 } else { 0x40 };
        unsafe {
            MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), flags);
        }
    }
}

fn main() -> ExitCode {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Info, Config::default());

    log::info!("attempting to patch resolve!");

    let mut dry_run = false;
    let mut explicit_path = None;
    for argument in std::env::args().skip(1) {
        match argument.as_str() {
            "--help" | "-h" => {
                println!("Usage: resolvepatch [--dry-run] [path-to-Resolve.exe]");
                return ExitCode::SUCCESS;
            }
            "--dry-run" => dry_run = true,
            _ if argument.starts_with('-') || explicit_path.is_some() => {
                log::error!("{}", PatchError::InvalidArguments);
                return ExitCode::FAILURE;
            }
            _ => explicit_path = Some(argument),
        }
    }
    let result = locate(explicit_path).and_then(|path| {
        log::info!("target: {path}");
        patch(&path, dry_run)
    });
    match result {
        Ok(()) => {
            let message = if dry_run {
                "Validation complete."
            } else {
                "Successfully patched and configured."
            };
            log::info!("{message}");
            #[cfg(windows)]
            if windows_ui::launched_standalone() {
                windows_ui::message_box("resolvepatch", message, false);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let message = e.to_string();
            log::error!("failed: {message}");
            let log_path = std::env::temp_dir().join("resolvepatch-error.log");
            let log_path = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .ok()
                .and_then(|mut file| {
                    writeln!(file, "resolvepatch failed: {message}")
                        .ok()
                        .map(|_| log_path)
                });
            #[cfg(windows)]
            if windows_ui::launched_standalone() {
                let dialog = match &log_path {
                    Some(path) => format!("{message}\n\nLog: {}", path.display()),
                    None => message,
                };
                windows_ui::message_box("resolvepatch failed", &dialog, true);
            }
            ExitCode::FAILURE
        }
    }
}

fn executable_from_command(command: &str) -> Option<&str> {
    command
        .trim()
        .strip_prefix('"')?
        .split_once('"')
        .map(|(path, _)| path)
        .filter(|path| !path.is_empty())
}

fn path_from_shellopen() -> Option<String> {
    fn path_from_shellopen_internal(typ: &str) -> Option<String> {
        if let Ok(key) =
            CURRENT_USER.open(format!(r#"Software\Classes\{}\shell\open\command"#, typ))
            && let Ok(key) = key.get_string("")
            && let Some(key) = executable_from_command(&key)
            && Path::new(key).exists()
        {
            Some(key.to_string())
        } else {
            None
        }
    }

    const EXT_TYPES: &'static [&'static str] = &[
        "ResolveBinFile",
        "ResolveDrpFile",
        "ResolveDBKeyFile",
        "ResolveTimelineFile",
        "ResolveTemplateBundle",
    ];

    EXT_TYPES
        .iter()
        .filter_map(|typ| path_from_shellopen_internal(typ))
        .next()
}

fn locate(explicit_path: Option<String>) -> Result<String, PatchError> {
    if let Some(path) = explicit_path {
        return if Path::new(&path).is_file() {
            Ok(path)
        } else {
            Err(PatchError::ResolveNotFound)
        };
    }

    if let Some(path) = path_from_shellopen() {
        log::info!("Resolve found via regkey: {path}");
        Ok(path)
    } else {
        const DEFAULT_PATH: &'static str =
            r#"C:\Program Files\Blackmagic Design\DaVinci Resolve\Resolve.exe"#;

        if std::fs::exists(DEFAULT_PATH).is_ok_and(|x| x) {
            Ok(DEFAULT_PATH.to_string())
        } else {
            Err(PatchError::ResolveNotFound)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_calls_handle_negative_offsets_and_reject_out_of_bounds() {
        assert_eq!(relative_target(20, -10, 100).unwrap(), 15);
        assert_eq!(relative_target(20, 10, 100).unwrap(), 35);
        assert!(relative_target(0, -6, 100).is_err());
        assert!(relative_target(20, 75, 100).is_err());
        assert!(relative_target(usize::MAX, 0, 100).is_err());
    }

    #[test]
    fn association_parser_handles_arguments_and_malformed_commands() {
        assert_eq!(
            executable_from_command(r#""C:\Program Files\Resolve.exe" "%1""#),
            Some(r"C:\Program Files\Resolve.exe")
        );
        assert_eq!(
            executable_from_command(r#""D:\Resolve.exe" --flag "%1""#),
            Some(r"D:\Resolve.exe")
        );
        for malformed in ["", "\"", "\"\"", "unquoted.exe", "\"unterminated"] {
            assert_eq!(executable_from_command(malformed), None);
        }
    }

    #[test]
    fn backup_keeps_every_version_without_overwriting() {
        let directory = std::env::temp_dir().join(format!(
            "resolvepatch-backup-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("Resolve.exe");
        let legacy_backup = directory.join("Resolve.exe.bak");
        let first_backup = directory.join("Resolve.exe.21.2.2.bak");
        let second_backup = directory.join("Resolve.exe.21.2.2.1.bak");
        std::fs::write(&legacy_backup, b"legacy").unwrap();
        std::fs::write(&source, b"original").unwrap();
        assert_eq!(create_backup(&source, (21, 2, 2)).unwrap(), first_backup);
        std::fs::write(&source, b"modified").unwrap();
        assert_eq!(create_backup(&source, (21, 2, 2)).unwrap(), second_backup);
        assert_eq!(std::fs::read(&legacy_backup).unwrap(), b"legacy");
        assert_eq!(std::fs::read(&first_backup).unwrap(), b"original");
        assert_eq!(std::fs::read(&second_backup).unwrap(), b"modified");
        std::fs::remove_file(source).unwrap();
        std::fs::remove_file(legacy_backup).unwrap();
        std::fs::remove_file(first_backup).unwrap();
        std::fs::remove_file(second_backup).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
