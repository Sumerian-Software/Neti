using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261219041142_ExportLeases : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "lease_until",
            schema: "audit",
            table: "export_checkpoints",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.DropColumn(
            name: "tx_id",
            schema: "audit",
            table: "export_checkpoints");

        migrationBuilder.DropIndex(
            name: "IX_events_tx_id_id",
            schema: "audit",
            table: "events");

        migrationBuilder.DropColumn(
            name: "tx_id",
            schema: "audit",
            table: "events");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "tx_id",
            schema: "audit",
            table: "events",
            type: "xid8",
            nullable: false,
            defaultValueSql: "pg_current_xact_id()");

        migrationBuilder.CreateIndex(
            name: "IX_events_tx_id_id",
            schema: "audit",
            table: "events",
            columns: new[] { "tx_id", "id" });

        migrationBuilder.AddColumn<string>(
            name: "tx_id",
            schema: "audit",
            table: "export_checkpoints",
            type: "xid8",
            nullable: false,
            defaultValueSql: "'0'::xid8");

        migrationBuilder.DropColumn(
            name: "lease_until",
            schema: "audit",
            table: "export_checkpoints");
    }
}
