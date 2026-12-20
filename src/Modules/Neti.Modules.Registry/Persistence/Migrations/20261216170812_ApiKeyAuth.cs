using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Registry.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216170812_ApiKeyAuth : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "api_key",
            schema: "registry",
            table: "mcp_servers",
            type: "text",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "api_key_header",
            schema: "registry",
            table: "mcp_servers",
            type: "character varying(64)",
            maxLength: 64,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "api_key",
            schema: "registry",
            table: "mcp_servers");

        migrationBuilder.DropColumn(
            name: "api_key_header",
            schema: "registry",
            table: "mcp_servers");
    }
}
