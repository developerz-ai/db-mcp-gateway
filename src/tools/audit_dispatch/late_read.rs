//! What a call reads, for a tool that can only say so once it holds the
//! caller's grants.

use std::sync::{Arc, OnceLock};

use crate::audit::{self, AuditRow};

/// Named by the work, and from then on what every row of the call stores as
/// `sql`. The guard is armed before the work waits for anything, so its row
/// cannot wait for the name: it takes it when it is written.
#[derive(Debug, Clone, Default)]
pub(in crate::tools) struct LateRead(Arc<OnceLock<String>>);

impl LateRead {
    /// Name what is read. Known before the intent row, its `sql` is what this
    /// returns; known later, only the completion row has it. The first name
    /// stays.
    pub fn name(&self, read: String) -> &str {
        self.0.get_or_init(|| read)
    }

    pub(super) fn apply(&self, row: &mut AuditRow) {
        if let Some(read) = self.0.get() {
            let (sql, truncated) = audit::cap_stored_sql(read);
            row.sql = Some(sql);
            row.sql_truncated = truncated;
        }
    }
}
