using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Auth.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217030524_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "auth");

        migrationBuilder.CreateTable(
            name: "providers",
            schema: "auth",
            columns: table => new
            {
                name = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                display_name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                preset = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                tenant = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                client_id = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                client_secret = table.Column<string>(type: "text", nullable: true),
                allowed_email_domains = table.Column<List<string>>(type: "text[]", nullable: false),
                required_claims = table.Column<string>(type: "jsonb", nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                created_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_providers", x => x.name);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "providers",
            schema: "auth");
    }
}
