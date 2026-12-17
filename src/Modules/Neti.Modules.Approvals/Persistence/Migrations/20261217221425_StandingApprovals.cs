using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217221425_StandingApprovals : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "standing",
            schema: "approvals",
            columns: table => new
            {
                id = table.Column<Guid>(type: "uuid", nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                tool = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                person_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                granted_by = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                granted_by_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                granted_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                from_request = table.Column<Guid>(type: "uuid", nullable: true),
                comment = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                last_used_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                uses = table.Column<int>(type: "integer", nullable: false),
                revoked_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                revoked_by = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_standing", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_standing_server_id_tool_subject",
            schema: "approvals",
            table: "standing",
            columns: new[] { "server_id", "tool", "subject" },
            filter: "revoked_at IS NULL");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "standing",
            schema: "approvals");
    }
}
