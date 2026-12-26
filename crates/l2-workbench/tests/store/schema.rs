use super::{Connection, Result, create, validate};

#[test]
fn failed_schema_creation_rolls_back_tables_and_version() -> Result<()> {
    let mut connection = Connection::open_in_memory()?;
    // Force a failure after earlier tables and the schema header have been written
    connection.execute_batch("CREATE TABLE packets(existing INTEGER)")?;
    create(&mut connection)
        .err()
        .ok_or("accepted a conflicting table")?;
    assert!(connection.is_autocommit());
    assert!(validate(&connection).is_err());
    let tables: String = connection.query_row(
        "SELECT group_concat(name) FROM sqlite_schema WHERE type='table'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(tables, "packets");

    connection.execute_batch("DROP TABLE packets")?;
    create(&mut connection)?;
    validate(&connection)?;
    assert!(connection.is_autocommit());
    Ok(())
}
