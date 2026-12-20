using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216225947_AuditDestinations : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "destinations",
            schema: "audit",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                name = table.Column<string>(type: "character varying(60)", maxLength: 60, nullable: false),
                type = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                url = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                enabled = table.Column<bool>(type: "boolean", nullable: false),
                secret = table.Column<string>(type: "text", nullable: true),
                headers = table.Column<string>(type: "text", nullable: true),
                header_names = table.Column<List<string>>(type: "text[]", nullable: false),
                actions = table.Column<List<string>>(type: "text[]", nullable: false),
                send_history = table.Column<bool>(type: "boolean", nullable: false),
                created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                created_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                xmin = table.Column<uint>(type: "xid", rowVersion: true, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_destinations", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_destinations_name",
            schema: "audit",
            table: "destinations",
            column: "name",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "destinations",
            schema: "audit");
    }
}
