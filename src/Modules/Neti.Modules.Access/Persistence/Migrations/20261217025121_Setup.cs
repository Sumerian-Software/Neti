using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217025121_Setup : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "setup",
            schema: "access",
            columns: table => new
            {
                id = table.Column<int>(type: "integer", nullable: false),
                code_hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                issued_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                issued_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                failed_attempts = table.Column<int>(type: "integer", nullable: false),
                acknowledged = table.Column<List<string>>(type: "text[]", nullable: false),
                dismissed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_setup", x => x.id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "setup",
            schema: "access");
    }
}
