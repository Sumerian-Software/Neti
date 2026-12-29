using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261229155115_RequestOperation : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AlterColumn<string>(
            name: "tool",
            schema: "approvals",
            table: "standing",
            type: "character varying(400)",
            maxLength: 400,
            nullable: false,
            oldClrType: typeof(string),
            oldType: "character varying(128)",
            oldMaxLength: 128);

        migrationBuilder.AddColumn<string>(
            name: "operation",
            schema: "approvals",
            table: "requests",
            type: "character varying(200)",
            maxLength: 200,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "operation",
            schema: "approvals",
            table: "requests");

        migrationBuilder.AlterColumn<string>(
            name: "tool",
            schema: "approvals",
            table: "standing",
            type: "character varying(128)",
            maxLength: 128,
            nullable: false,
            oldClrType: typeof(string),
            oldType: "character varying(400)",
            oldMaxLength: 400);
    }
}
