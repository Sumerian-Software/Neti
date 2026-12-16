using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.PromptSecurity.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216210555_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "prompt_security");

        migrationBuilder.CreateTable(
            name: "allowances",
            schema: "prompt_security",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                rule_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_name = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                match = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                reason = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                created_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_allowances", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "detections",
            schema: "prompt_security",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                subject = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                user_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                client_id = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_name = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                tool = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                point = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                rule_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                severity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                rule_action = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                outcome = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                excerpt = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                match = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: false),
                secret = table.Column<bool>(type: "boolean", nullable: false),
                status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                history = table.Column<List<string>>(type: "text[]", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_detections", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "rule_settings",
            schema: "prompt_security",
            columns: table => new
            {
                rule_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                severity = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                action = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_rule_settings", x => x.rule_id);
            });

        migrationBuilder.CreateTable(
            name: "scan_counts",
            schema: "prompt_security",
            columns: table => new
            {
                day = table.Column<DateOnly>(type: "date", nullable: false),
                scanned = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_scan_counts", x => x.day);
            });

        migrationBuilder.CreateTable(
            name: "server_modes",
            schema: "prompt_security",
            columns: table => new
            {
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_name = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_server_modes", x => x.server_id);
            });

        migrationBuilder.CreateTable(
            name: "settings",
            schema: "prompt_security",
            columns: table => new
            {
                id = table.Column<int>(type: "integer", nullable: false),
                mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                fail_mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                mode_changed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                mode_changed_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                mode_reason = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_settings", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_allowances_rule_id_server_id",
            schema: "prompt_security",
            table: "allowances",
            columns: new[] { "rule_id", "server_id" });

        migrationBuilder.CreateIndex(
            name: "IX_detections_at",
            schema: "prompt_security",
            table: "detections",
            column: "at");

        migrationBuilder.CreateIndex(
            name: "IX_detections_rule_id_at",
            schema: "prompt_security",
            table: "detections",
            columns: new[] { "rule_id", "at" });

        migrationBuilder.CreateIndex(
            name: "IX_detections_status_at",
            schema: "prompt_security",
            table: "detections",
            columns: new[] { "status", "at" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "allowances",
            schema: "prompt_security");

        migrationBuilder.DropTable(
            name: "detections",
            schema: "prompt_security");

        migrationBuilder.DropTable(
            name: "rule_settings",
            schema: "prompt_security");

        migrationBuilder.DropTable(
            name: "scan_counts",
            schema: "prompt_security");

        migrationBuilder.DropTable(
            name: "server_modes",
            schema: "prompt_security");

        migrationBuilder.DropTable(
            name: "settings",
            schema: "prompt_security");
    }
}
