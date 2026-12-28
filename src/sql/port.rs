//! Pluggable SQL driver/wire port traits (`SqlBackendPort` and `SqlTransactionPort`).

use async_trait::async_trait;

use crate::{
    error::RemoteStorageError,
    sql::dialect::{SqlDialect, SqlStatement},
};

/// Bound parameter value passed into a parameterized [`SqlStatement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    /// SQL `NULL`.
    Null,
    /// Signed 64-bit integer (`BIGINT` / `SMALLINT` / `TINYINT`).
    Int64(i64),
    /// UTF-8 text (`TEXT` / `LONGTEXT` / `VARCHAR` / `CHAR`).
    Text(String),
    /// Raw binary bytes (`BYTEA` / `LONGBLOB`).
    Bytes(Vec<u8>),
}

/// Typed column value returned by a [`SqlRow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlValue {
    /// SQL `NULL`.
    Null,
    /// Signed 64-bit integer column value.
    Int64(i64),
    /// UTF-8 text column value.
    Text(String),
    /// Binary byte column value.
    Bytes(Vec<u8>),
}

/// Result row returned by [`SqlBackendPort::query`] or [`SqlTransactionPort::query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlRow {
    columns: Vec<SqlValue>,
}

impl SqlRow {
    /// Construct a row from positional column values.
    pub const fn new(columns: Vec<SqlValue>) -> Self {
        Self { columns }
    }

    /// Number of columns in this row.
    pub fn len(&self) -> usize {
        self.columns.len()
    }

    /// Returns `true` if this row has no columns.
    pub fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }

    /// Bounds-checked column accessor.
    pub fn get(&self, index: usize) -> Option<&SqlValue> {
        self.columns.get(index)
    }

    /// Extract a required `i64` column at `index`.
    pub fn i64_at(&self, index: usize, field: &'static str) -> Result<i64, RemoteStorageError> {
        match self.columns.get(index) {
            Some(SqlValue::Int64(value)) => Ok(*value),
            other => Err(RemoteStorageError::CorruptData {
                context: format!("expected Int64 for `{field}` at column {index}, got {other:?}"),
            }),
        }
    }

    /// Extract a required UTF-8 string column at `index`.
    pub fn string_at(
        &self,
        index: usize,
        field: &'static str,
    ) -> Result<String, RemoteStorageError> {
        match self.columns.get(index) {
            Some(SqlValue::Text(value)) => Ok(value.clone()),
            other => Err(RemoteStorageError::CorruptData {
                context: format!("expected Text for `{field}` at column {index}, got {other:?}"),
            }),
        }
    }

    /// Extract an optional UTF-8 string column at `index`.
    pub fn opt_string_at(
        &self,
        index: usize,
        field: &'static str,
    ) -> Result<Option<String>, RemoteStorageError> {
        match self.columns.get(index) {
            Some(SqlValue::Null) => Ok(None),
            Some(SqlValue::Text(value)) => Ok(Some(value.clone())),
            other => Err(RemoteStorageError::CorruptData {
                context: format!(
                    "expected nullable Text for `{field}` at column {index}, got {other:?}"
                ),
            }),
        }
    }

    /// Extract a required binary column at `index`.
    pub fn bytes_at(
        &self,
        index: usize,
        field: &'static str,
    ) -> Result<Vec<u8>, RemoteStorageError> {
        match self.columns.get(index) {
            Some(SqlValue::Bytes(value)) => Ok(value.clone()),
            other => Err(RemoteStorageError::CorruptData {
                context: format!("expected Bytes for `{field}` at column {index}, got {other:?}"),
            }),
        }
    }
}

/// Active transactional SQL handle supporting atomic fenced-CAS mutations.
///
/// Implementations must ensure read-committed or serializable row locking on `FOR UPDATE`
/// queries and roll back uncommitted changes if dropped without calling [`Self::commit`].
#[async_trait]
pub trait SqlTransactionPort: Send {
    /// Execute a parameterized query returning rows inside the open transaction.
    async fn query(
        &mut self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<Vec<SqlRow>, RemoteStorageError>;

    /// Execute a parameterized mutation returning affected row count inside the open transaction.
    async fn execute(
        &mut self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<u64, RemoteStorageError>;

    /// Atomically commit all mutations performed in this transaction.
    async fn commit(self: Box<Self>) -> Result<(), RemoteStorageError>;

    /// Explicitly roll back all uncommitted mutations performed in this transaction.
    async fn rollback(self: Box<Self>) -> Result<(), RemoteStorageError>;
}

/// Pluggable PostgreSQL or MySQL driver/pool port backing [`crate::SqlSessionStore`].
#[async_trait]
pub trait SqlBackendPort: Send + Sync {
    /// SQL dialect spoken by this backend (`Postgres` or `MySql`).
    fn dialect(&self) -> SqlDialect;

    /// Execute ordered idempotent DDL statements (typically during startup initialization).
    async fn execute_ddl(&self, statements: &[String]) -> Result<(), RemoteStorageError>;

    /// Execute a read-only parameterized query outside an explicit write transaction.
    async fn query(
        &self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<Vec<SqlRow>, RemoteStorageError>;

    /// Begin a durable SQL write transaction with row-locking support (`FOR UPDATE`).
    async fn begin_transaction(&self) -> Result<Box<dyn SqlTransactionPort>, RemoteStorageError>;
}
