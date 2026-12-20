using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216231517_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "access");

        migrationBuilder.CreateTable(
            name: "groups",
            schema: "access",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(60)", maxLength: 60, nullable: false),
                description = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                subjects = table.Column<List<string>>(type: "text[]", nullable: false),
                claims = table.Column<string>(type: "jsonb", nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                created_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_groups", x => x.id);
            });

        migrationBuilder.CreateTable(
            name: "people",
            schema: "access",
            columns: table => new
            {
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                provider = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                claims = table.Column<string>(type: "jsonb", nullable: false),
                first_seen_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                last_sign_in_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_people", x => x.subject);
            });

        migrationBuilder.CreateTable(
            name: "servers",
            schema: "access",
            columns: table => new
            {
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                group_ids = table.Column<List<Guid>>(type: "uuid[]", nullable: false),
                tool_mode = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_servers", x => x.server_id);
            });

        migrationBuilder.CreateTable(
            name: "tools",
            schema: "access",
            columns: table => new
            {
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                description = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: true),
                enabled = table.Column<bool>(type: "boolean", nullable: true),
                first_seen_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_tools", x => new { x.server_id, x.name });
            });

        migrationBuilder.CreateIndex(
            name: "IX_groups_name",
            schema: "access",
            table: "groups",
            column: "name",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "groups",
            schema: "access");

        migrationBuilder.DropTable(
            name: "people",
            schema: "access");

        migrationBuilder.DropTable(
            name: "servers",
            schema: "access");

        migrationBuilder.DropTable(
            name: "tools",
            schema: "access");
    }
}
