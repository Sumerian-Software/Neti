using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Auth.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261220065259_RevokedFamilies : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "revoked_families",
            schema: "auth",
            columns: table => new
            {
                family_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_revoked_families", x => x.family_id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_revoked_families_expires_at",
            schema: "auth",
            table: "revoked_families",
            column: "expires_at");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "revoked_families",
            schema: "auth");
    }
}
