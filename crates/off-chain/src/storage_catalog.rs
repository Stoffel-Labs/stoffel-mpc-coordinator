use std::ops::Bound::{Excluded, Unbounded};
use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use stoffel_mpc_coordinator_shared::CoordinatorError;

/// Storage chosen by the trusted operator for an execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableStorage {
    pub tenant_id: [u8; 32],
    /// Omit to explicitly select tenant-wide storage for the compiled program.
    pub storage_instance_id: Option<[u8; 32]>,
}

impl DurableStorage {
    pub fn validate(self) -> Result<(), CoordinatorError> {
        if self.tenant_id == [0; 32] || self.storage_instance_id == Some([0; 32]) {
            return Err(CoordinatorError::StorageCatalog(
                "tenant and storage instance IDs must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// One operator-admitted scope. Historical program builds have separate rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScope {
    pub program_hash: [u8; 32],
    pub storage: DurableStorage,
}

const SCOPES: TableDefinition<&[u8; 97], ()> = TableDefinition::new("storage-scopes-v1");
pub const STORAGE_SCOPE_PAGE_SIZE: usize = 256;

impl StorageScope {
    fn key(self) -> [u8; 97] {
        let mut key = [0; 97];
        key[..32].copy_from_slice(&self.storage.tenant_id);
        key[32..64].copy_from_slice(&self.program_hash);
        if let Some(instance_id) = self.storage.storage_instance_id {
            key[64] = 1;
            key[65..].copy_from_slice(&instance_id);
        }
        key
    }

    fn from_key(key: &[u8; 97]) -> Self {
        let mut tenant_id = [0; 32];
        tenant_id.copy_from_slice(&key[..32]);
        let mut program_hash = [0; 32];
        program_hash.copy_from_slice(&key[32..64]);
        let storage_instance_id = (key[64] == 1).then(|| {
            let mut id = [0; 32];
            id.copy_from_slice(&key[65..]);
            id
        });
        Self {
            program_hash,
            storage: DurableStorage {
                tenant_id,
                storage_instance_id,
            },
        }
    }
}

pub(crate) struct StorageCatalog(Database);

fn catalog_error(error: impl std::fmt::Display) -> CoordinatorError {
    CoordinatorError::StorageCatalog(error.to_string())
}

impl StorageCatalog {
    pub(crate) fn open(path: &Path) -> Result<Self, CoordinatorError> {
        let db = Database::create(path).map_err(catalog_error)?;
        let write = db.begin_write().map_err(catalog_error)?;
        drop(write.open_table(SCOPES).map_err(catalog_error)?);
        write.commit().map_err(catalog_error)?;
        Ok(Self(db))
    }

    pub(crate) fn record(&self, scope: StorageScope) -> Result<(), CoordinatorError> {
        let key = scope.key();
        let write = self.0.begin_write().map_err(catalog_error)?;
        {
            let mut scopes = write.open_table(SCOPES).map_err(catalog_error)?;
            if scopes.get(&key).map_err(catalog_error)?.is_some() {
                return Ok(());
            }
            scopes.insert(&key, ()).map_err(catalog_error)?;
        }
        write.commit().map_err(catalog_error)
    }

    pub(crate) fn list(
        &self,
        after: Option<StorageScope>,
    ) -> Result<Vec<StorageScope>, CoordinatorError> {
        let txn = self.0.begin_read().map_err(catalog_error)?;
        let scopes = txn.open_table(SCOPES).map_err(catalog_error)?;
        let start = after.map(StorageScope::key);
        let lower = start.as_ref().map_or(Unbounded, Excluded);
        scopes
            .range::<&[u8; 97]>((lower, Unbounded))
            .map_err(catalog_error)?
            .take(STORAGE_SCOPE_PAGE_SIZE)
            .map(|row| {
                let (key, _) = row.map_err(catalog_error)?;
                Ok(StorageScope::from_key(key.value()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_cursor_excludes_the_last_returned_scope() {
        let directory = tempfile::tempdir().unwrap();
        let catalog = StorageCatalog::open(&directory.path().join("catalog.redb")).unwrap();
        let mut expected = Vec::new();
        for index in 1..=STORAGE_SCOPE_PAGE_SIZE + 1 {
            let mut hash = [0; 32];
            hash[..4].copy_from_slice(&(index as u32).to_be_bytes());
            let scope = StorageScope {
                program_hash: hash,
                storage: DurableStorage {
                    tenant_id: [1; 32],
                    storage_instance_id: None,
                },
            };
            catalog.record(scope).unwrap();
            expected.push(scope);
        }
        let first = catalog.list(None).unwrap();
        assert_eq!(first, expected[..STORAGE_SCOPE_PAGE_SIZE]);
        let next = catalog.list(first.last().copied()).unwrap();
        assert_eq!(next, expected[STORAGE_SCOPE_PAGE_SIZE..]);
        assert!(catalog.list(next.last().copied()).unwrap().is_empty());
    }

    #[test]
    fn catalog_reopens_shared_and_instance_scopes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("storage.redb");
        let shared = StorageScope {
            program_hash: [2; 32],
            storage: DurableStorage {
                tenant_id: [1; 32],
                storage_instance_id: None,
            },
        };
        let instance = StorageScope {
            storage: DurableStorage {
                storage_instance_id: Some([3; 32]),
                ..shared.storage
            },
            ..shared
        };
        {
            let catalog = StorageCatalog::open(&path).unwrap();
            catalog.record(instance).unwrap();
            catalog.record(shared).unwrap();
            catalog.record(instance).unwrap();
        }
        let catalog = StorageCatalog::open(&path).unwrap();
        assert_eq!(catalog.list(None).unwrap(), vec![shared, instance]);
        assert_eq!(catalog.list(Some(shared)).unwrap(), vec![instance]);
        assert!(catalog.list(Some(instance)).unwrap().is_empty());
    }
}
