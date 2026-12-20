using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Approvals.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261217173702_RevokeAndWithdraw : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "revoke_comment",
            schema: "approvals",
            table: "requests",
            type: "character varying(1000)",
            maxLength: 1000,
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "revoked_at",
            schema: "approvals",
            table: "requests",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "revoked_by",
            schema: "approvals",
            table: "requests",
            type: "character varying(300)",
            maxLength: 300,
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "revoked_by_name",
            schema: "approvals",
            table: "requests",
            type: "character varying(256)",
            maxLength: 256,
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "revoke_comment",
            schema: "approvals",
            table: "requests");

        migrationBuilder.DropColumn(
            name: "revoked_at",
            schema: "approvals",
            table: "requests");

        migrationBuilder.DropColumn(
            name: "revoked_by",
            schema: "approvals",
            table: "requests");

        migrationBuilder.DropColumn(
            name: "revoked_by_name",
            schema: "approvals",
            table: "requests");
    }
}
