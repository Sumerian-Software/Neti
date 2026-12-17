using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217162205_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "approvals");

        migrationBuilder.CreateTable(
            name: "channels",
            schema: "approvals",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                settings = table.Column<string>(type: "jsonb", nullable: false),
                secret = table.Column<string>(type: "text", nullable: true),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                last_sent_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                last_error = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_channels", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "requests",
            schema: "approvals",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                requested_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                person_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                client_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                tool = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                arguments = table.Column<string>(type: "jsonb", nullable: false),
                arguments_hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                risk = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                tier = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                reasons = table.Column<List<string>>(type: "text[]", nullable: false),
                state = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                decided_by = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                decided_by_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                decided_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                comment = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                used_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_requests", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "settings",
            schema: "approvals",
            columns: table => new
            {
                id = table.Column<int>(type: "integer", nullable: false),
                mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                medium_tier = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                high_tier = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                bulk_medium = table.Column<int>(type: "integer", nullable: false),
                bulk_high = table.Column<int>(type: "integer", nullable: false),
                hold_seconds = table.Column<int>(type: "integer", nullable: false),
                valid_hours = table.Column<int>(type: "integer", nullable: false),
                changed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                changed_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_settings", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "tool_rules",
            schema: "approvals",
            columns: table => new
            {
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                tool = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                server = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                rule = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_tool_rules", x => new { x.server_id, x.tool });
            });

        migrationBuilder.CreateIndex(
            name: "IX_channels_name",
            schema: "approvals",
            table: "channels",
            column: "name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_requests_arguments_hash_state",
            schema: "approvals",
            table: "requests",
            columns: new[] { "arguments_hash", "state" });

        migrationBuilder.CreateIndex(
            name: "IX_requests_requested_at",
            schema: "approvals",
            table: "requests",
            column: "requested_at");

        migrationBuilder.CreateIndex(
            name: "IX_requests_state_expires_at",
            schema: "approvals",
            table: "requests",
            columns: new[] { "state", "expires_at" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "channels",
            schema: "approvals");

        migrationBuilder.DropTable(
            name: "requests",
            schema: "approvals");

        migrationBuilder.DropTable(
            name: "settings",
            schema: "approvals");

        migrationBuilder.DropTable(
            name: "tool_rules",
            schema: "approvals");
    }
}
