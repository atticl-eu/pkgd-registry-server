use std::io::Read;
use std::path::Component;
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};
use tracing::{warn, info};

/// Maximum uncompressed size of a single file inside a tarball (16 MiB).
pub const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total uncompressed bytes across all entries in a tarball (100 MiB).
pub const MAX_TOTAL_DECOMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum number of entries allowed in a tarball.
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanResult {
    pub is_clean: bool,
    pub threats: Vec<String>,
}

fn is_unsafe_link_target(
    entry_type: EntryType,
    entry_path: &std::path::Path,
    link_target: &std::path::Path,
) -> bool {
    if link_target.is_absolute() {
        return true;
    }

    // Hardlinks (`EntryType::Link`) in tar are resolved relative to the archive root (depth = 0).
    // Symlinks (`EntryType::Symlink`) are resolved relative to the entry's parent directory.
    let mut depth: isize = 0;
    if entry_type == EntryType::Symlink
        && let Some(parent) = entry_path.parent()
    {
        for comp in parent.components() {
            match comp {
                Component::Normal(_) => depth += 1,
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
                Component::CurDir => {}
            }
        }
    }

    for comp in link_target.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
            Component::CurDir => {}
        }
    }

    false
}

pub fn scan_package(bytes: &[u8]) -> ScanResult {
    let mut threats = Vec::new();
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    let tar = GzDecoder::new(bytes);
    let mut archive = Archive::new(tar);
    let mut total_decompressed: u64 = 0;
    let mut entry_count: usize = 0;

    match archive.entries() {
        Ok(entries) => {
            for entry in entries {
                entry_count += 1;
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    threats.push(format!(
                        "Malware/Exploit detected: Archive exceeds maximum entry count ({})",
                        MAX_ARCHIVE_ENTRIES
                    ));
                    break;
                }

                let file = match entry {
                    Ok(f) => f,
                    Err(e) => {
                        threats.push(format!("Corrupted or unreadable archive entry: {}", e));
                        break;
                    }
                };

                let path = match file.path() {
                    Ok(p) => p.to_path_buf(),
                    Err(e) => {
                        threats.push(format!("Malformed file path in archive: {}", e));
                        continue;
                    }
                };
                let path_str = path.to_string_lossy().to_string();

                // Check for dangerous path traversal or absolute paths inside tar archive
                if path.is_absolute()
                    || path.components().any(|c| {
                        matches!(
                            c,
                            Component::ParentDir | Component::RootDir | Component::Prefix(_)
                        )
                    })
                {
                    threats.push(format!(
                        "Malware/Exploit detected: Path traversal attempt in '{}'",
                        path_str
                    ));
                }

                // Inspect symlinks and hardlinks to prevent archive escape
                let entry_type = file.header().entry_type();
                if matches!(entry_type, EntryType::Symlink | EntryType::Link) {
                    match file.link_name() {
                        Ok(Some(link_target)) => {
                            if is_unsafe_link_target(entry_type, &path, &link_target) {
                                threats.push(format!(
                                    "Malware/Exploit detected: Unsafe {} target '{}' in '{}'",
                                    if entry_type == EntryType::Symlink { "symlink" } else { "hardlink" },
                                    link_target.to_string_lossy(),
                                    path_str
                                ));
                            }
                        }
                        _ => {
                            threats.push(format!(
                                "Malware/Exploit detected: Invalid or unreadable link target in '{}'",
                                path_str
                            ));
                        }
                    }
                    continue;
                }

                // Check for suspicious/dangerous non-Linux extensions
                let suspicious_exts = [".exe", ".dll", ".bat", ".cmd", ".vbs"];
                for ext in suspicious_exts {
                    if path_str.ends_with(ext) {
                        threats.push(format!("Suspicious file extension found: {}", path_str));
                    }
                }

                // Reject declared oversized entries early
                if let Ok(declared_size) = file.header().size() {
                    if declared_size > MAX_ENTRY_BYTES {
                        threats.push(format!(
                            "Malware/Exploit detected: Decompression bomb — entry '{}' exceeds {} bytes",
                            path_str, MAX_ENTRY_BYTES
                        ));
                        break;
                    }
                    if total_decompressed.saturating_add(declared_size) > MAX_TOTAL_DECOMPRESSED_BYTES {
                        threats.push(format!(
                            "Malware/Exploit detected: Decompression bomb — total archive size exceeds {} bytes",
                            MAX_TOTAL_DECOMPRESSED_BYTES
                        ));
                        break;
                    }
                }

                // Bounded read to prevent gzip decompression bombs
                let remaining_total = MAX_TOTAL_DECOMPRESSED_BYTES.saturating_sub(total_decompressed);
                let read_cap = MAX_ENTRY_BYTES.min(remaining_total);
                let mut content = Vec::new();
                let mut limited = file.take(read_cap.saturating_add(1));

                match limited.read_to_end(&mut content) {
                    Ok(n) => {
                        let n_u64 = n as u64;
                        if n_u64 > MAX_ENTRY_BYTES || total_decompressed.saturating_add(n_u64) > MAX_TOTAL_DECOMPRESSED_BYTES {
                            threats.push(format!(
                                "Malware/Exploit detected: Decompression bomb detected while reading '{}'",
                                path_str
                            ));
                            break;
                        }
                        total_decompressed = total_decompressed.saturating_add(n_u64);

                        // Check for EICAR in uncompressed content
                        if content.windows(eicar.len()).any(|window| window == eicar) {
                            threats.push(format!("EICAR Test Signature detected in {}", path_str));
                        }

                        let suspicious_patterns = [
                            ("Reverse Shell pattern", vec!["/bin/sh -i", "/bin/bash -i", "nc -e /bin/sh"]),
                            ("Obfuscated code", vec!["eval(base64_decode", "eval(gzinflate", "exec(base64"]),
                        ];

                        let content_str = String::from_utf8_lossy(&content);
                        for (category, patterns) in suspicious_patterns {
                            for pattern in patterns {
                                if content_str.contains(pattern) {
                                    threats.push(format!("{} detected in {}: '{}'", category, path_str, pattern));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        threats.push(format!("Failed to read archive entry '{}': {}", path_str, e));
                        break;
                    }
                }
            }
        }
        Err(e) => {
            warn!("Failed to read tarball for scanning: {}", e);
            threats.push("Corrupted or invalid tarball structure".to_string());
        }
    }

    let is_clean = threats.is_empty();
    if !is_clean {
        warn!("Malware scan detected threats: {:?}", threats);
    } else {
        info!("Malware scan completed: No threats found.");
    }

    ScanResult {
        is_clean,
        threats,
    }
}
