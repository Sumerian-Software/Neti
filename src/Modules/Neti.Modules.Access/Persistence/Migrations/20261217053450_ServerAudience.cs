using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217053450_ServerAudience : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "audience",
            schema: "access",
            table: "servers",
            type: "character varying(16)",
            maxLength: 16,
            nullable: false,
            defaultValue: "Everyone");

        // Servers configured before audiences existed keep the access they had: groups if any, otherwise everyone.
        migrationBuilder.Sql("UPDATE access.servers SET audience = 'Groups' WHERE cardinality(group_ids) > 0;");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "audience",
            schema: "access",
            table: "servers");
    }
}
