using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261229162535_ConditionalRules : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "conditional_rules",
            schema: "approvals",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                tool = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                rule = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                conditions = table.Column<string>(type: "jsonb", nullable: false),
                covers_high = table.Column<bool>(type: "boolean", nullable: false),
                from_request = table.Column<Guid>(type: "uuid", nullable: true),
                updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                updated_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_conditional_rules", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_conditional_rules_server_id_tool",
            schema: "approvals",
            table: "conditional_rules",
            columns: new[] { "server_id", "tool" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "conditional_rules",
            schema: "approvals");
    }
}
