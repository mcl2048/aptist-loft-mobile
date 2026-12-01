use super::*;
use loft_core::{
    WP_SNAPSHOT_BYTES, WP_SNAPSHOT_CHUNK, WP_SNAPSHOT_RECORDS, WpSnapshotFolder, WpSnapshotHead,
    WpSnapshotRecord, WpSnapshotStore, WpVaultFolder, WpVaultSummary,
};
use rusqlite::OptionalExtension;
fn number(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}
fn sql_number(value: u64) -> Result<i64, CoreError> {
    i64::try_from(value).map_err(|_| CoreError::StorageUnavailable)
}

impl SqlCipherStore {
    fn snapshot_generation(&self, scope: &str, staging: bool) -> Result<i64, CoreError> {
        let field = if staging { "staging" } else { "active" };
        self.connection.query_row(&format!("SELECT s.generation FROM wp_snapshots s JOIN wp_snapshot_state p ON s.generation=p.{field} WHERE s.scope=?1"),[scope],|row|row.get(0)).map_err(read_error)
    }
    fn snapshot_clear_generation(
        connection: &Connection,
        generation: i64,
    ) -> Result<(), CoreError> {
        for table in [
            "wp_snapshot_chunks",
            "wp_snapshot_records",
            "wp_snapshot_folders",
            "wp_snapshots",
        ] {
            connection
                .execute(
                    &format!("DELETE FROM {table} WHERE generation=?1"),
                    [generation],
                )
                .map_err(sql_error)?;
        }
        Ok(())
    }
    fn snapshot_read_generation(
        &self,
        generation: i64,
        offset: u64,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if limit > 32 * 1024 * 1024 || offset > WP_SNAPSHOT_BYTES {
            return Err(CoreError::StorageUnavailable);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(limit));
        let first = offset / WP_SNAPSHOT_CHUNK as u64;
        let last = (offset + limit as u64).saturating_sub(1) / WP_SNAPSHOT_CHUNK as u64;
        let mut statement=self.connection.prepare("SELECT position,data FROM wp_snapshot_chunks WHERE generation=?1 AND position BETWEEN ?2 AND ?3 ORDER BY position").map_err(read_error)?;
        let mut rows = statement
            .query(params![generation, sql_number(first)?, sql_number(last)?])
            .map_err(read_error)?;
        let mut expected = first;
        while let Some(row) = rows.next().map_err(read_error)? {
            let position: u64 = number(row, 0).map_err(read_error)?;
            if position != expected {
                return Err(CoreError::StorageRecoveryRequired);
            }
            let raw = row
                .get_ref(1)
                .and_then(|v| Ok(v.as_blob()?))
                .map_err(read_error)?;
            let start = if position == first {
                (offset % WP_SNAPSHOT_CHUNK as u64) as usize
            } else {
                0
            };
            if start > raw.len() {
                return Err(CoreError::StorageRecoveryRequired);
            }
            let count = (limit - out.len()).min(raw.len() - start);
            out.extend_from_slice(&raw[start..start + count]);
            expected += 1;
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }
}
impl WpSnapshotStore for SqlCipherStore {
    fn wp_snapshot_head(&self, scope: &str) -> Result<Option<WpSnapshotHead>, CoreError> {
        self.connection.query_row("SELECT s.scope,s.revision,s.total,s.synced,s.records,s.folders FROM wp_snapshots s JOIN wp_snapshot_state p ON s.generation=p.active WHERE s.scope=?1",[scope],|r|Ok(WpSnapshotHead{scope:r.get(0)?,revision:r.get(1)?,total_bytes:number(r,2)?,synced_at:number(r,3)?,records:number(r,4)?,folders:number(r,5)?})).optional().map_err(read_error)
    }
    fn wp_snapshot_begin(&mut self, head: &WpSnapshotHead) -> Result<(), CoreError> {
        if head.total_bytes == 0
            || head.total_bytes > WP_SNAPSHOT_BYTES
            || head.scope.len() != 64
            || head.revision.len() != 64
        {
            return Err(CoreError::StorageUnavailable);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        let active: Option<i64> = tx
            .query_row(
                "SELECT active FROM wp_snapshot_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(read_error)?;
        let generation = if active == Some(1) { 2 } else { 1 };
        Self::snapshot_clear_generation(&tx, generation)?;
        tx.execute(
            "INSERT INTO wp_snapshots(generation,scope,revision,total) VALUES(?1,?2,?3,?4)",
            params![
                generation,
                head.scope,
                head.revision,
                sql_number(head.total_bytes)?
            ],
        )
        .map_err(sql_error)?;
        tx.execute(
            "UPDATE wp_snapshot_state SET staging=?1 WHERE singleton=1",
            [generation],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(commit_error)
    }
    fn wp_snapshot_append(
        &mut self,
        scope: &str,
        revision: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), CoreError> {
        if data.is_empty()
            || data.len() > WP_SNAPSHOT_CHUNK
            || !offset.is_multiple_of(WP_SNAPSHOT_CHUNK as u64)
        {
            return Err(CoreError::StorageUnavailable);
        }
        let generation = self.snapshot_generation(scope, true)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        let changed=tx.execute("UPDATE wp_snapshots SET downloaded=downloaded+?1 WHERE generation=?2 AND scope=?3 AND revision=?4 AND downloaded=?5 AND downloaded+?1<=total",params![data.len()as i64,generation,scope,revision,sql_number(offset)?]).map_err(sql_error)?;
        if changed != 1 {
            return Err(CoreError::StorageUnavailable);
        }
        tx.execute(
            "INSERT INTO wp_snapshot_chunks VALUES(?1,?2,?3)",
            params![
                generation,
                sql_number(offset / WP_SNAPSHOT_CHUNK as u64)?,
                data
            ],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(commit_error)
    }
    fn wp_snapshot_read(
        &self,
        scope: &str,
        staging: bool,
        offset: u64,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.snapshot_read_generation(self.snapshot_generation(scope, staging)?, offset, limit)
    }
    fn wp_snapshot_record(
        &mut self,
        scope: &str,
        record: &WpSnapshotRecord,
    ) -> Result<(), CoreError> {
        if record.position >= WP_SNAPSHOT_RECORDS
            || record.start >= record.end
            || record.end > WP_SNAPSHOT_BYTES
        {
            return Err(CoreError::StorageUnavailable);
        }
        let generation = self.snapshot_generation(scope, true)?;
        let summary =
            serde_json::to_vec(&record.summary).map_err(|_| CoreError::StorageUnavailable)?;
        let folders = Zeroizing::new(
            serde_json::to_string(&record.folder_ids).map_err(|_| CoreError::StorageUnavailable)?,
        );
        self.connection
            .execute(
                "INSERT INTO wp_snapshot_records VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    generation,
                    sql_number(record.position)?,
                    sql_number(record.start)?,
                    sql_number(record.end)?,
                    summary,
                    record.summary.archived,
                    folders.as_str()
                ],
            )
            .map_err(sql_error)?;
        Ok(())
    }
    fn wp_snapshot_folder(
        &mut self,
        scope: &str,
        record: &WpSnapshotFolder,
    ) -> Result<(), CoreError> {
        if record.position >= WP_SNAPSHOT_RECORDS {
            return Err(CoreError::StorageUnavailable);
        }
        let generation = self.snapshot_generation(scope, true)?;
        let summary =
            serde_json::to_vec(&record.folder).map_err(|_| CoreError::StorageUnavailable)?;
        self.connection
            .execute(
                "INSERT INTO wp_snapshot_folders VALUES(?1,?2,?3,?4)",
                params![
                    generation,
                    sql_number(record.position)?,
                    record.folder.source_id,
                    summary
                ],
            )
            .map_err(sql_error)?;
        Ok(())
    }
    fn wp_snapshot_index_begin(&mut self) -> Result<(), CoreError> {
        self.connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(sql_error)
    }
    fn wp_snapshot_index_abort(&mut self) {
        let _ = self.connection.execute_batch("ROLLBACK");
    }
    fn wp_snapshot_publish(
        &mut self,
        head: &WpSnapshotHead,
        metadata: &[u8],
    ) -> Result<(), CoreError> {
        if head.records > WP_SNAPSHOT_RECORDS
            || head.folders > WP_SNAPSHOT_RECORDS
            || metadata.len() > 32 * 1024 * 1024
        {
            return Err(CoreError::StorageUnavailable);
        }
        let generation = self.snapshot_generation(&head.scope, true)?;
        let tx = &self.connection;
        if tx.is_autocommit() {
            return Err(CoreError::StorageUnavailable);
        }
        let records: u64 = tx
            .query_row(
                "SELECT COUNT(*) FROM wp_snapshot_records WHERE generation=?1",
                [generation],
                |r| number(r, 0),
            )
            .map_err(read_error)?;
        let folders: u64 = tx
            .query_row(
                "SELECT COUNT(*) FROM wp_snapshot_folders WHERE generation=?1",
                [generation],
                |r| number(r, 0),
            )
            .map_err(read_error)?;
        if records != head.records || folders != head.folders {
            return Err(CoreError::StorageRecoveryRequired);
        }
        let changed=tx.execute("UPDATE wp_snapshots SET records=?1,folders=?2,synced=?3,metadata=?4 WHERE generation=?5 AND scope=?6 AND revision=?7 AND downloaded=total",params![sql_number(records)?,sql_number(folders)?,sql_number(head.synced_at)?,metadata,generation,head.scope,head.revision]).map_err(sql_error)?;
        if changed != 1 {
            return Err(CoreError::StorageUnavailable);
        }
        let old: Option<i64> = tx
            .query_row(
                "SELECT active FROM wp_snapshot_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(read_error)?;
        tx.execute(
            "UPDATE wp_snapshot_state SET active=?1,staging=NULL WHERE singleton=1",
            [generation],
        )
        .map_err(sql_error)?;
        if let Some(old) = old {
            Self::snapshot_clear_generation(tx, old)?;
        }
        tx.execute_batch("COMMIT").map_err(commit_error)
    }
    fn wp_snapshot_clear(&mut self) -> Result<(), CoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        Self::snapshot_clear_generation(&tx, 1)?;
        Self::snapshot_clear_generation(&tx, 2)?;
        tx.execute(
            "UPDATE wp_snapshot_state SET active=NULL,staging=NULL WHERE singleton=1",
            [],
        )
        .map_err(sql_error)?;
        tx.commit().map_err(commit_error)
    }
    fn wp_snapshot_list(
        &self,
        scope: &str,
        folder: &str,
        archived: bool,
        offset: u64,
    ) -> Result<(Vec<WpVaultSummary>, u64), CoreError> {
        let generation = self.snapshot_generation(scope, false)?;
        let condition = if folder == "all" {
            "1=1".into()
        } else if folder == "unfiled" {
            "NOT EXISTS(SELECT 1 FROM json_each(r.folder_ids) j JOIN wp_snapshot_folders f ON f.generation=r.generation AND f.source_id=j.value)".into()
        } else {
            "EXISTS(SELECT 1 FROM json_each(r.folder_ids) j JOIN wp_snapshot_folders f ON f.generation=r.generation AND f.source_id=j.value WHERE f.position=?3)".to_string()
        };
        let position = folder
            .strip_prefix("folder:")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let parameters = params![generation, archived, sql_number(position)?];
        let count=self.connection.query_row(&format!("SELECT COUNT(*) FROM wp_snapshot_records r WHERE r.generation=?1 AND r.archived=?2 AND (?3>=0) AND {condition}"),parameters,|r|number(r,0)).map_err(read_error)?;
        let mut statement=self.connection.prepare(&format!("SELECT summary FROM wp_snapshot_records r WHERE r.generation=?1 AND r.archived=?2 AND (?3>=0) AND {condition} ORDER BY position LIMIT 20 OFFSET ?4")).map_err(read_error)?;
        let mut rows = statement
            .query(params![
                generation,
                archived,
                sql_number(position)?,
                sql_number(offset)?
            ])
            .map_err(read_error)?;
        let mut summaries = Vec::new();
        while let Some(row) = rows.next().map_err(read_error)? {
            let bytes: Vec<u8> = row.get(0).map_err(read_error)?;
            summaries.push(
                serde_json::from_slice(&bytes).map_err(|_| CoreError::StorageRecoveryRequired)?,
            );
        }
        Ok((summaries, count))
    }
    fn wp_snapshot_folders(
        &self,
        scope: &str,
        id: Option<&str>,
        offset: u64,
    ) -> Result<(Vec<WpVaultFolder>, u64, bool), CoreError> {
        let generation = self.snapshot_generation(scope, false)?;
        if let Some(id) = id {
            let position = id
                .strip_prefix("record:")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(CoreError::StorageUnavailable)?;
            let exists:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM wp_snapshot_records WHERE generation=?1 AND position=?2)",params![generation,sql_number(position)?],|r|r.get(0)).map_err(read_error)?;
            if !exists {
                return Err(CoreError::StorageUnavailable);
            }
        }
        let position = id
            .and_then(|id| id.strip_prefix("record:"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let condition = if id.is_some() {
            "EXISTS(SELECT 1 FROM wp_snapshot_records r,json_each(r.folder_ids) j WHERE r.generation=f.generation AND r.position=?2 AND j.value=f.source_id)"
        } else {
            "?2>=0"
        };
        let count:u64=self.connection.query_row(&format!("SELECT COUNT(*) FROM wp_snapshot_folders f WHERE f.generation=?1 AND {condition}"),params![generation,sql_number(position)?],|r|number(r,0)).map_err(read_error)?;
        let mut statement=self.connection.prepare(&format!("SELECT summary FROM wp_snapshot_folders f WHERE f.generation=?1 AND {condition} ORDER BY position LIMIT 20 OFFSET ?3")).map_err(read_error)?;
        let mut rows = statement
            .query(params![
                generation,
                sql_number(position)?,
                sql_number(offset)?
            ])
            .map_err(read_error)?;
        let mut folders = Vec::new();
        while let Some(row) = rows.next().map_err(read_error)? {
            let bytes: Vec<u8> = row.get(0).map_err(read_error)?;
            folders.push(
                serde_json::from_slice(&bytes).map_err(|_| CoreError::StorageRecoveryRequired)?,
            );
        }
        Ok((folders, count, id.is_some() && count == 0))
    }
    fn wp_snapshot_item(
        &self,
        scope: &str,
        id: Option<&str>,
        offset: u64,
        limit: usize,
    ) -> Result<(Zeroizing<Vec<u8>>, u64), CoreError> {
        let generation = self.snapshot_generation(scope, false)?;
        if let Some(id) = id {
            let position = id
                .strip_prefix("record:")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(CoreError::StorageUnavailable)?;
            let (start, end): (u64, u64) = self
                .connection
                .query_row(
                    "SELECT start,end FROM wp_snapshot_records WHERE generation=?1 AND position=?2",
                    params![generation, sql_number(position)?],
                    |r| Ok((number(r, 0)?, number(r, 1)?)),
                )
                .map_err(read_error)?;
            if offset >= end - start {
                return Err(CoreError::StorageUnavailable);
            }
            Ok((
                self.snapshot_read_generation(
                    generation,
                    start + offset,
                    limit.min((end - start - offset) as usize),
                )?,
                end - start,
            ))
        } else {
            let (raw,total):(Vec<u8>,u64)=self.connection.query_row("SELECT substr(metadata,?2,?3),length(metadata) FROM wp_snapshots WHERE generation=?1",params![generation,sql_number(offset+1)?,i64::try_from(limit).map_err(|_|CoreError::StorageUnavailable)?],|r|Ok((r.get(0)?,number(r,1)?))).map_err(read_error)?;
            if offset >= total {
                return Err(CoreError::StorageUnavailable);
            }
            Ok((Zeroizing::new(raw), total))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loft_core::{LocalConfigEdit, LocalConfigStore, PrivateRecord};
    const KEY: [u8; 32] = [91; 32];
    fn head(revision: char, total: u64) -> WpSnapshotHead {
        WpSnapshotHead {
            scope: "a".repeat(64),
            revision: revision.to_string().repeat(64),
            total_bytes: total,
            synced_at: 17,
            records: 0,
            folders: 0,
        }
    }
    fn committed(store: &mut SqlCipherStore) {
        let source = b"{\"items\":[],\"folders\":[]}";
        let head = head('b', source.len() as u64);
        store.wp_snapshot_begin(&head).unwrap();
        store
            .wp_snapshot_append(&head.scope, &head.revision, 0, source)
            .unwrap();
        store.wp_snapshot_index_begin().unwrap();
        store
            .wp_snapshot_publish(&head, b"{\"folders\":[]}")
            .unwrap();
    }
    #[test]
    fn schema_four_migration_preserves_nodes_settings_private_records_and_reserves_assistant() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration.db");
        let mut store = SqlCipherStore::open(&path, &KEY, true).unwrap();
        store
            .commit(
                1,
                LocalConfigEdit::ImportNode {
                    id: 1,
                    uri: "socks5://synthetic.example:1080",
                },
            )
            .unwrap();
        let records = [
            PrivateRecord::Vault,
            PrivateRecord::Hub,
            PrivateRecord::Protection,
            PrivateRecord::Notes,
            PrivateRecord::WordPress,
        ];
        for record in records {
            store
                .commit_private(record, Some(b"encrypted-synthetic-private-row"))
                .unwrap();
        }
        store.connection.execute_batch("DROP TABLE wp_snapshot_chunks;DROP TABLE wp_snapshot_records;DROP TABLE wp_snapshot_folders;DROP TABLE wp_snapshots;DROP TABLE wp_snapshot_state;PRAGMA user_version=4;").unwrap();
        drop(store);
        let mut store = SqlCipherStore::open(&path, &KEY, false).unwrap();
        assert_eq!(pragma::<u32>(&store.connection, "user_version").unwrap(), 5);
        assert_eq!(store.load_config().unwrap().generation, 1);
        let mut nodes = Vec::new();
        store
            .visit_nodes(&mut |id, uri| {
                nodes.push((id, uri.to_owned()));
                Ok(())
            })
            .unwrap();
        assert_eq!(nodes, vec![(1, "socks5://synthetic.example:1080".into())]);
        for record in records {
            assert_eq!(
                store.load_private(record).unwrap().unwrap().as_slice(),
                b"encrypted-synthetic-private-row"
            );
        }
        store
            .commit_private(PrivateRecord::AssistantConfig, Some(&vec![7; 65536]))
            .unwrap();
        assert!(
            store
                .commit_private(PrivateRecord::AssistantConfig, Some(&vec![7; 65537]))
                .is_err()
        );
        assert!(store.wp_snapshot_head(&"a".repeat(64)).unwrap().is_none());
    }
    #[test]
    fn process_reopen_incomplete_stage_and_sqlite_full_keep_prior_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atomic.db");
        let mut store = SqlCipherStore::open(&path, &KEY, true).unwrap();
        committed(&mut store);
        let next = head('c', 65536);
        store.wp_snapshot_begin(&next).unwrap();
        store
            .wp_snapshot_append(&next.scope, &next.revision, 0, &vec![b'x'; 32768])
            .unwrap();
        drop(store);
        let mut store = SqlCipherStore::open(&path, &KEY, false).unwrap();
        assert_eq!(
            store
                .wp_snapshot_head(&next.scope)
                .unwrap()
                .unwrap()
                .revision,
            "b".repeat(64)
        );
        let pages: i64 = pragma(&store.connection, "page_count").unwrap();
        store
            .connection
            .pragma_update(None, "max_page_count", pages)
            .unwrap();
        // A larger source cannot fit. The prior generation remains committed and readable.
        let mut failed = false;
        for offset in (32768..65536).step_by(32768) {
            if store
                .wp_snapshot_append(&next.scope, &next.revision, offset, &vec![b'x'; 32768])
                .is_err()
            {
                failed = true;
                break;
            }
        }
        assert!(failed);
        assert_eq!(
            store
                .wp_snapshot_head(&next.scope)
                .unwrap()
                .unwrap()
                .revision,
            "b".repeat(64)
        );
        assert_eq!(
            store
                .wp_snapshot_item(&next.scope, None, 0, 32768)
                .unwrap()
                .0
                .as_slice(),
            b"{\"folders\":[]}"
        );
        assert!(
            store
                .wp_snapshot_begin(&head('d', WP_SNAPSHOT_BYTES + 1))
                .is_err()
        );
    }
}
