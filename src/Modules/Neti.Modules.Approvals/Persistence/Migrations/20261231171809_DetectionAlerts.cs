using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261231171809_DetectionAlerts : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "approvals",
            schema: "approvals",
            table: "channels",
            type: "boolean",
            nullable: false,
            defaultValue: true);

        migrationBuilder.AddColumn<bool>(
            name: "detections",
            schema: "approvals",
            table: "channels",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "min_severity",
            schema: "approvals",
            table: "channels",
            type: "character varying(16)",
            maxLength: 16,
            nullable: false,
            defaultValue: "High");

        migrationBuilder.CreateTable(
            name: "alert_windows",
            schema: "approvals",
            columns: table => new
            {
                repeat_key = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                window_id = table.Column<Guid>(type: "uuid", nullable: false),
                ends_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                repeats = table.Column<string>(type: "jsonb", nullable: true),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_alert_windows", x => x.repeat_key);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "alert_windows",
            schema: "approvals");

        migrationBuilder.DropColumn(
            name: "approvals",
            schema: "approvals",
            table: "channels");

        migrationBuilder.DropColumn(
            name: "detections",
            schema: "approvals",
            table: "channels");

        migrationBuilder.DropColumn(
            name: "min_severity",
            schema: "approvals",
            table: "channels");
    }
}
