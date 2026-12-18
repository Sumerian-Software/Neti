using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261218164419_ClientIp : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "client_ip",
            schema: "audit",
            table: "events",
            type: "character varying(64)",
            maxLength: 64,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "client_ip",
            schema: "audit",
            table: "events");
    }
}
