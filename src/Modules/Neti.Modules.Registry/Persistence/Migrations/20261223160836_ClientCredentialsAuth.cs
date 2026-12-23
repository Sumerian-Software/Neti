using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Registry.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261223160836_ClientCredentialsAuth : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "oauth_audience",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(2048)",
            maxLength: 2048,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "oauth_token_endpoint",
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
            name: "oauth_audience",
            schema: "registry",
            table: "mcp_servers");

        migrationBuilder.DropColumn(
            name: "oauth_token_endpoint",
            schema: "registry",
            table: "mcp_servers");
    }
}
