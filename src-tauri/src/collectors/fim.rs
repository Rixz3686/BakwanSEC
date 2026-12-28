use crate::db::Database;
use crate::models::security::{BaselineStatus, FileBaseline, NewFileBaseline};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn hash_file_sha256(path: &Path) -> Result<(String, u64, String), String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let size = meta.len();
    let modified_at = meta
        .modified()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_else(|_| Utc::now().to_rfc3339());

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = format!("{:x}", hasher.finalize());
    Ok((digest, size, modified_at))
}

pub fn add_or_update_baseline(db: &Database, path_str: &str) -> Result<i64, String> {
    let path = Path::new(path_str);
    if !path.is_file() {
        return Err(format!("file not found: {path_str}"));
    }
    let (sha256, size, modified_at) = hash_file_sha256(path)?;
    let now = Utc::now().to_rfc3339();
    db.upsert_file_baseline(&NewFileBaseline {
        path: path_str,
        sha256: &sha256,
        size_bytes: size,
        modified_at: &modified_at,
        status: BaselineStatus::Baseline,
        last_hash: &sha256,
        checked_at: &now,
    })
    .map_err(|e| e.to_string())
}

pub fn verify_all_baselines(db: &Database) -> Result<Vec<FileBaseline>, String> {
    let baselines = db.list_file_baselines().map_err(|e| e.to_string())?;
    let now = Utc::now().to_rfc3339();

    let updates: Vec<(i64, BaselineStatus, String)> = baselines
        .par_iter()
        .map(|item| {
            let path = Path::new(&item.path);
            if !path.exists() {
                return (item.id, BaselineStatus::Missing, String::new());
            }
            match hash_file_sha256(path) {
                Ok((current_hash, _, _)) => {
                    let next_status = if current_hash == item.sha256 {
                        BaselineStatus::Baseline
                    } else {
                        BaselineStatus::Modified
                    };
                    (item.id, next_status, current_hash)
                }
                Err(_) => (item.id, BaselineStatus::Missing, String::new()),
            }
        })
        .collect();

    for (id, status, current_hash) in updates {
        db.update_file_baseline_status(id, status, &current_hash, &now)
            .map_err(|e| e.to_string())?;
    }

    db.list_file_baselines().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fim_detects_modified_and_missing_files() {
        let db = Database::open_in_memory().unwrap();
        let temp_path = std::env::temp_dir().join(format!("bakwansec_fim_{}.txt", std::process::id()));
        std::fs::write(&temp_path, b"initial content").unwrap();
        let path_str = temp_path.to_string_lossy().into_owned();

        add_or_update_baseline(&db, &path_str).unwrap();
        let initial = verify_all_baselines(&db).unwrap();
        assert_eq!(initial[0].status, BaselineStatus::Baseline);

        std::fs::write(&temp_path, b"tampered content").unwrap();
        let modified = verify_all_baselines(&db).unwrap();
        assert_eq!(modified[0].status, BaselineStatus::Modified);

        std::fs::remove_file(&temp_path).unwrap();
        let missing = verify_all_baselines(&db).unwrap();
        assert_eq!(missing[0].status, BaselineStatus::Missing);
    }
}
