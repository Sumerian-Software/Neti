using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217165421_RequestClient : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "client",
            schema: "approvals",
            table: "requests",
            type: "character varying(256)",
            maxLength: 256,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "client",
            schema: "approvals",
            table: "requests");
    }
}
