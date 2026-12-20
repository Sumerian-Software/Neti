using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Auth.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261220064623_SignInStorage : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "access_tokens",
            schema: "auth",
            columns: table => new
            {
                hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                family_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                grant = table.Column<string>(type: "text", nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_access_tokens", x => x.hash);
            });

        migrationBuilder.CreateTable(
            name: "authorization_codes",
            schema: "auth",
            columns: table => new
            {
                hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                grant = table.Column<string>(type: "text", nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_authorization_codes", x => x.hash);
            });

        migrationBuilder.CreateTable(
            name: "consents",
            schema: "auth",
            columns: table => new
            {
                key = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_consents", x => x.key);
            });

        migrationBuilder.CreateTable(
            name: "refresh_tokens",
            schema: "auth",
            columns: table => new
            {
                hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                family_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                grant = table.Column<string>(type: "text", nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                spent_until = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_refresh_tokens", x => x.hash);
            });

        migrationBuilder.CreateTable(
            name: "registered_clients",
            schema: "auth",
            columns: table => new
            {
                client_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                client = table.Column<string>(type: "text", nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_registered_clients", x => x.client_id);
            });

        migrationBuilder.CreateTable(
            name: "signed_out",
            schema: "auth",
            columns: table => new
            {
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_signed_out", x => x.subject);
            });

        migrationBuilder.CreateIndex(
            name: "IX_access_tokens_expires_at",
            schema: "auth",
            table: "access_tokens",
            column: "expires_at");

        migrationBuilder.CreateIndex(
            name: "IX_access_tokens_family_id",
            schema: "auth",
            table: "access_tokens",
            column: "family_id");

        migrationBuilder.CreateIndex(
            name: "IX_access_tokens_subject",
            schema: "auth",
            table: "access_tokens",
            column: "subject");

        migrationBuilder.CreateIndex(
            name: "IX_authorization_codes_expires_at",
            schema: "auth",
            table: "authorization_codes",
            column: "expires_at");

        migrationBuilder.CreateIndex(
            name: "IX_consents_expires_at",
            schema: "auth",
            table: "consents",
            column: "expires_at");

        migrationBuilder.CreateIndex(
            name: "IX_refresh_tokens_expires_at",
            schema: "auth",
            table: "refresh_tokens",
            column: "expires_at");

        migrationBuilder.CreateIndex(
            name: "IX_refresh_tokens_family_id",
            schema: "auth",
            table: "refresh_tokens",
            column: "family_id");

        migrationBuilder.CreateIndex(
            name: "IX_refresh_tokens_subject",
            schema: "auth",
            table: "refresh_tokens",
            column: "subject");

        migrationBuilder.CreateIndex(
            name: "IX_registered_clients_expires_at",
            schema: "auth",
            table: "registered_clients",
            column: "expires_at");

        migrationBuilder.CreateIndex(
            name: "IX_signed_out_expires_at",
            schema: "auth",
            table: "signed_out",
            column: "expires_at");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "access_tokens",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "authorization_codes",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "consents",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "refresh_tokens",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "registered_clients",
            schema: "auth");

        migrationBuilder.DropTable(
            name: "signed_out",
            schema: "auth");
    }
}
