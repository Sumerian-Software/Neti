using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217232856_ServerToolHints : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "server_destructive_hint",
            schema: "access",
            table: "tools",
            type: "boolean",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "server_read_only_hint",
            schema: "access",
            table: "tools",
            type: "boolean",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "server_title",
            schema: "access",
            table: "tools",
            type: "character varying(200)",
            maxLength: 200,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "server_destructive_hint",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "server_read_only_hint",
            schema: "access",
            table: "tools");

        migrationBuilder.DropColumn(
            name: "server_title",
            schema: "access",
            table: "tools");
    }
}
