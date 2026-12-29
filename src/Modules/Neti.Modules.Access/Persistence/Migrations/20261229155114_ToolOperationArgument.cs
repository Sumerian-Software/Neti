using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261229155114_ToolOperationArgument : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "operation_argument",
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
            name: "operation_argument",
            schema: "access",
            table: "tools");
    }
}
