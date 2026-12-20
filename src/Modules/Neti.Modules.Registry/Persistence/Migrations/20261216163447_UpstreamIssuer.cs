using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Registry.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216163447_UpstreamIssuer : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "oauth_issuer",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(2048)",
            maxLength: 2048,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "oauth_issuer",
            schema: "registry",
            table: "mcp_servers");
    }
}
