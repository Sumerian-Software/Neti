using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Access.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261228194847_PeopleImports : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AlterColumn<DateTimeOffset>(
            name: "last_sign_in_at",
            schema: "access",
            table: "people",
            type: "timestamp with time zone",
            nullable: true,
            oldClrType: typeof(DateTimeOffset),
            oldType: "timestamp with time zone");

        migrationBuilder.CreateTable(
            name: "people_imports",
            schema: "access",
            columns: table => new
            {
                provider = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                groups = table.Column<string>(type: "jsonb", nullable: false),
                synced_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                synced_by = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_people_imports", x => x.provider);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "people_imports",
            schema: "access");

        migrationBuilder.AlterColumn<DateTimeOffset>(
            name: "last_sign_in_at",
            schema: "access",
            table: "people",
            type: "timestamp with time zone",
            nullable: false,
            defaultValue: new DateTimeOffset(new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)),
            oldClrType: typeof(DateTimeOffset),
            oldType: "timestamp with time zone",
            oldNullable: true);
    }
}
