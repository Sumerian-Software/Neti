using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Connections.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216161348_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "connections");

        migrationBuilder.CreateTable(
            name: "registrations",
            schema: "connections",
            columns: table => new
            {
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                issuer = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                client_id = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                client_secret = table.Column<string>(type: "text", nullable: true),
                auth_method = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                redirect_uri = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                registered_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_registrations", x => new { x.server_id, x.issuer });
            });

        migrationBuilder.CreateTable(
            name: "user_tokens",
            schema: "connections",
            columns: table => new
            {
                subject = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                server_id = table.Column<Guid>(type: "uuid", nullable: false),
                server_url = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                issuer = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                resource = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                token_endpoint = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                revocation_endpoint = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                client_kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                client_id = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                auth_method = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                access_token = table.Column<string>(type: "text", nullable: false),
                refresh_token = table.Column<string>(type: "text", nullable: true),
                expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                scope = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                state = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                user_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                connected_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                refreshed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                last_error = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_user_tokens", x => new { x.subject, x.server_id });
            });

        migrationBuilder.CreateIndex(
            name: "IX_user_tokens_server_id",
            schema: "connections",
            table: "user_tokens",
            column: "server_id");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "registrations",
            schema: "connections");

        migrationBuilder.DropTable(
            name: "user_tokens",
            schema: "connections");
    }
}
