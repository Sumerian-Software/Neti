using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Registry.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216160840_UpstreamAuth : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "auth_mode",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(16)",
            maxLength: 16,
            nullable: false,
            defaultValue: "none");

        migrationBuilder.AddColumn<string>(
            name: "oauth_client_id",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(2048)",
            maxLength: 2048,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "oauth_client_secret",
            schema: "registry",
            table: "mcp_servers",
            type: "text",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "oauth_scopes",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(1024)",
            maxLength: 1024,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "auth_mode",
            schema: "registry",
            table: "mcp_servers");

        migrationBuilder.DropColumn(
            name: "oauth_client_id",
            schema: "registry",
            table: "mcp_servers");

        migrationBuilder.DropColumn(
            name: "oauth_client_secret",
            schema: "registry",
            table: "mcp_servers");

        migrationBuilder.DropColumn(
            name: "oauth_scopes",
            schema: "registry",
            table: "mcp_servers");
    }
}
