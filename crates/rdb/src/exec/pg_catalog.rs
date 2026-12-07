//! PostgreSQL `pg_catalog.*` and `information_schema.*` virtual introspection tables
//! supporting `psql`, `sqlx`, `Prisma`, `Drizzle`, `JDBC`, `psycopg3`, and `DBeaver`.

use crate::catalog::{DatabaseMeta, RdbCatalog};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbResult, RdbRow, RdbValue};

/// Virtual table scan result `(column_metas, rows)`.
pub struct VirtualTableData {
    pub columns: Vec<RdbColumnMeta>,
    pub rows: Vec<RdbRow>,
}

/// Resolve a `pg_catalog.*` or `information_schema.*` virtual table if `schema`/`name` matches.
pub fn scan_virtual_table(
    catalog: &RdbCatalog,
    cluster_id: &str,
    db: &DatabaseMeta,
    schema: Option<&str>,
    table_name: &str,
) -> RdbResult<Option<VirtualTableData>> {
    let lname = table_name.to_ascii_lowercase();
    let lschema = schema.map(str::to_ascii_lowercase);
    let is_pg = matches!(lschema.as_deref(), None | Some("pg_catalog"));
    let is_info = lschema.as_deref() == Some("information_schema");

    if is_pg {
        match lname.as_str() {
            "pg_class" => return Ok(Some(build_pg_class(catalog, db)?)),
            "pg_namespace" => return Ok(Some(build_pg_namespace(catalog, db)?)),
            "pg_attribute" => return Ok(Some(build_pg_attribute(catalog, db)?)),
            "pg_type" => return Ok(Some(build_pg_type())),
            "pg_index" => return Ok(Some(build_pg_index(catalog, db)?)),
            "pg_database" => return Ok(Some(build_pg_database(catalog, cluster_id)?)),
            "pg_roles" => return Ok(Some(build_pg_roles(catalog, cluster_id)?)),
            "pg_extension" => return Ok(Some(build_pg_extension(db))),
            "pg_settings" => return Ok(Some(build_pg_settings())),
            _ => {}
        }
    }
    if is_info {
        match lname.as_str() {
            "tables" => return Ok(Some(build_info_tables(catalog, db)?)),
            "columns" => return Ok(Some(build_info_columns(catalog, db)?)),
            "schemata" => return Ok(Some(build_info_schemata(catalog, db)?)),
            _ => {}
        }
    }
    Ok(None)
}

fn col(name: &str, ty: RdbColumnType) -> RdbColumnMeta {
    RdbColumnMeta::simple(name, ty, true)
}

fn build_pg_namespace(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("nspname", RdbColumnType::Text),
    ];
    let mut rows = vec![
        RdbRow {
            values: vec![RdbValue::Int4(11), RdbValue::Text("pg_catalog".into())],
        },
        RdbRow {
            values: vec![
                RdbValue::Int4(13191),
                RdbValue::Text("information_schema".into()),
            ],
        },
    ];
    for s in catalog.list_schemas(db.db_id)? {
        rows.push(RdbRow {
            values: vec![RdbValue::Int4(s.schema_oid as i32), RdbValue::Text(s.name)],
        });
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_class(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("relname", RdbColumnType::Text),
        col("relnamespace", RdbColumnType::Int4),
        col("relkind", RdbColumnType::Text),
        col("reltuples", RdbColumnType::Float4),
    ];
    let schemas = catalog.list_schemas(db.db_id)?;
    let schema_oid_of = |name: &str| -> i32 {
        schemas
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .map_or(2200, |s| s.schema_oid as i32)
    };
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        rows.push(RdbRow {
            values: vec![
                RdbValue::Int4(t.table_oid as i32),
                RdbValue::Text(t.name),
                RdbValue::Int4(schema_oid_of(&t.schema_name)),
                RdbValue::Text("r".into()),
                RdbValue::Float4(0.0),
            ],
        });
    }
    for ix in catalog.list_indexes(db.db_id)? {
        rows.push(RdbRow {
            values: vec![
                RdbValue::Int4(ix.index_oid as i32),
                RdbValue::Text(ix.name),
                RdbValue::Int4(schema_oid_of(&ix.schema_name)),
                RdbValue::Text("i".into()),
                RdbValue::Float4(0.0),
            ],
        });
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_attribute(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("attrelid", RdbColumnType::Int4),
        col("attname", RdbColumnType::Text),
        col("atttypid", RdbColumnType::Int4),
        col("attnum", RdbColumnType::Int2),
        col("attnotnull", RdbColumnType::Bool),
        col("attisdropped", RdbColumnType::Bool),
    ];
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(RdbRow {
                values: vec![
                    RdbValue::Int4(t.table_oid as i32),
                    RdbValue::Text(c.name.clone()),
                    RdbValue::Int4(c.col_type.pg_type_oid() as i32),
                    RdbValue::Int2((idx + 1) as i16),
                    RdbValue::Bool(!c.nullable),
                    RdbValue::Bool(false),
                ],
            });
        }
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_type() -> VirtualTableData {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("typname", RdbColumnType::Text),
        col("typnamespace", RdbColumnType::Int4),
        col("typlen", RdbColumnType::Int2),
    ];
    let builtins: &[(i32, &str, i16)] = &[
        (16, "bool", 1),
        (17, "bytea", -1),
        (20, "int8", 8),
        (21, "int2", 2),
        (23, "int4", 4),
        (25, "text", -1),
        (700, "float4", 4),
        (701, "float8", 8),
        (1114, "timestamp", 8),
        (1184, "timestamptz", 8),
        (1700, "numeric", -1),
        (2950, "uuid", 16),
        (3802, "jsonb", -1),
        (16385, "vector", -1),
    ];
    let rows = builtins
        .iter()
        .map(|&(oid, name, len)| RdbRow {
            values: vec![
                RdbValue::Int4(oid),
                RdbValue::Text(name.into()),
                RdbValue::Int4(11),
                RdbValue::Int2(len),
            ],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

fn build_pg_index(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("indexrelid", RdbColumnType::Int4),
        col("indrelid", RdbColumnType::Int4),
        col("indisunique", RdbColumnType::Bool),
        col("indisprimary", RdbColumnType::Bool),
        col("indisvalid", RdbColumnType::Bool),
    ];
    let rows = catalog
        .list_indexes(db.db_id)?
        .into_iter()
        .map(|ix| RdbRow {
            values: vec![
                RdbValue::Int4(ix.index_oid as i32),
                RdbValue::Int4(ix.table_oid as i32),
                RdbValue::Bool(ix.unique),
                RdbValue::Bool(false),
                RdbValue::Bool(true),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_database(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("datname", RdbColumnType::Text),
        col("datallowconn", RdbColumnType::Bool),
        col("datistemplate", RdbColumnType::Bool),
    ];
    let rows = catalog
        .list_databases(cluster_id)?
        .into_iter()
        .map(|d| RdbRow {
            values: vec![
                RdbValue::Int4(d.db_id as i32),
                RdbValue::Text(d.name),
                RdbValue::Bool(true),
                RdbValue::Bool(false),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_roles(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("rolname", RdbColumnType::Text),
        col("rolsuper", RdbColumnType::Bool),
        col("rolcanlogin", RdbColumnType::Bool),
        col("rolrdsiam", RdbColumnType::Bool),
    ];
    let rows = catalog
        .list_roles(cluster_id)?
        .into_iter()
        .map(|r| {
            let has_iam = r.has_rds_iam();
            RdbRow {
                values: vec![
                    RdbValue::Int4(r.role_oid as i32),
                    RdbValue::Text(r.name),
                    RdbValue::Bool(r.is_superuser),
                    RdbValue::Bool(r.can_login),
                    RdbValue::Bool(has_iam),
                ],
            }
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_extension(db: &DatabaseMeta) -> VirtualTableData {
    let cols = vec![
        col("extname", RdbColumnType::Text),
        col("extversion", RdbColumnType::Text),
        col("extschema", RdbColumnType::Text),
    ];
    let rows = db
        .extensions
        .iter()
        .map(|ext| RdbRow {
            values: vec![
                RdbValue::Text(ext.name.clone()),
                RdbValue::Text(ext.version.clone()),
                RdbValue::Text(ext.schema.clone()),
            ],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

fn build_pg_settings() -> VirtualTableData {
    let cols = vec![
        col("name", RdbColumnType::Text),
        col("setting", RdbColumnType::Text),
    ];
    let pairs = [
        ("server_version", "16.4"),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("TimeZone", "UTC"),
        ("default_transaction_isolation", "read committed"),
    ];
    let rows = pairs
        .into_iter()
        .map(|(k, v)| RdbRow {
            values: vec![RdbValue::Text(k.into()), RdbValue::Text(v.into())],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

fn build_info_tables(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("table_catalog", RdbColumnType::Text),
        col("table_schema", RdbColumnType::Text),
        col("table_name", RdbColumnType::Text),
        col("table_type", RdbColumnType::Text),
    ];
    let rows = catalog
        .list_tables(db.db_id)?
        .into_iter()
        .map(|t| RdbRow {
            values: vec![
                RdbValue::Text(db.name.clone()),
                RdbValue::Text(t.schema_name),
                RdbValue::Text(t.name),
                RdbValue::Text("BASE TABLE".into()),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_info_columns(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("table_catalog", RdbColumnType::Text),
        col("table_schema", RdbColumnType::Text),
        col("table_name", RdbColumnType::Text),
        col("column_name", RdbColumnType::Text),
        col("ordinal_position", RdbColumnType::Int4),
        col("is_nullable", RdbColumnType::Text),
        col("data_type", RdbColumnType::Text),
    ];
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(RdbRow {
                values: vec![
                    RdbValue::Text(db.name.clone()),
                    RdbValue::Text(t.schema_name.clone()),
                    RdbValue::Text(t.name.clone()),
                    RdbValue::Text(c.name.clone()),
                    RdbValue::Int4((idx + 1) as i32),
                    RdbValue::Text(if c.nullable { "YES" } else { "NO" }.into()),
                    RdbValue::Text(c.col_type.pg_type_name()),
                ],
            });
        }
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_info_schemata(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("catalog_name", RdbColumnType::Text),
        col("schema_name", RdbColumnType::Text),
        col("schema_owner", RdbColumnType::Text),
    ];
    let rows = catalog
        .list_schemas(db.db_id)?
        .into_iter()
        .map(|s| RdbRow {
            values: vec![
                RdbValue::Text(db.name.clone()),
                RdbValue::Text(s.name),
                RdbValue::Text(s.owner),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}
