using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261215232804_AuditExport : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Export reads events in commit order: by inserting transaction, below the oldest one still running.
            migrationBuilder.Sql("""
                ALTER TABLE audit.events ADD COLUMN tx_id xid8 NOT NULL DEFAULT pg_current_xact_id();
                CREATE INDEX "IX_events_tx_id_id" ON audit.events (tx_id, id);
                CREATE TABLE audit.export_checkpoints (
                    exporter varchar(32) PRIMARY KEY,
                    tx_id xid8 NOT NULL,
                    event_id bigint NOT NULL,
                    exported bigint NOT NULL DEFAULT 0,
                    last_success_at timestamptz,
                    last_error varchar(512),
                    last_error_at timestamptz,
                    consecutive_failures integer NOT NULL DEFAULT 0,
                    node varchar(256),
                    node_since timestamptz,
                    destination varchar(512)
                );
                """);
        }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DROP TABLE audit.export_checkpoints;
                DROP INDEX audit."IX_events_tx_id_id";
                ALTER TABLE audit.events DROP COLUMN tx_id;
                """);
        }
}
