pub mod repository;

use rusqlite::Connection;
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;

const MIGRATION_001: &str = include_str!("../../migrations/001_initial_schema.sql");
const MIGRATION_002: &str = include_str!("../../migrations/002_security_suite.sql");

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database lock poisoned")]
    LockPoisoned,
    #[error("invalid data: {0}")]
    InvalidData(String),
}

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        // journal_mode=WAL only applies to file-backed DBs; foreign_keys resets per connection.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY; PRAGMA mmap_size = 4194304; PRAGMA cache_size = -1024; PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(MIGRATION_001)?;
        conn.execute_batch(MIGRATION_002)?;
        Self::ensure_registry_hive_column(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(MIGRATION_001)?;
        conn.execute_batch(MIGRATION_002)?;
        Self::ensure_registry_hive_column(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn ensure_registry_hive_column(conn: &Connection) -> Result<(), DbError> {
        let mut stmt = conn.prepare("PRAGMA table_info(app_permissions)")?;
        let has_col = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == "registry_hive");
        if !has_col {
            conn.execute_batch(
                "ALTER TABLE app_permissions ADD COLUMN registry_hive TEXT NOT NULL DEFAULT 'hkcu';",
            )?;
        }
        Ok(())
    }

    pub(crate) fn with_conn<F, T>(&self, f: F) -> Result<T, DbError>
    where
        F: FnOnce(&Connection) -> Result<T, DbError>,
    {
        let guard = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        f(&guard)
    }

    pub fn shrink_memory(&self) -> Result<(), DbError> {
        self.with_conn(|conn| {
            conn.execute_batch("PRAGMA shrink_memory;")?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_sets_low_memory_pragmas_and_shrink_memory_succeeds() {
        let path = std::env::temp_dir().join(format!("bakwansec_db_mem_{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let db = Database::open(&path).expect("open temp db");

        let (cache_size, mmap_size): (i64, i64) = db
            .with_conn(|conn| {
                let cs: i64 = conn.query_row("PRAGMA cache_size;", [], |r| r.get(0))?;
                let ms: i64 = conn.query_row("PRAGMA mmap_size;", [], |r| r.get(0))?;
                Ok((cs, ms))
            })
            .expect("query pragmas");

        assert_eq!(cache_size, -1024);
        assert!(mmap_size <= 4_194_304);
        assert!(db.shrink_memory().is_ok());

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }
}
