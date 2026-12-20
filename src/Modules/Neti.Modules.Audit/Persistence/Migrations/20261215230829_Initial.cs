using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261215230829_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.EnsureSchema(
            name: "audit");

        migrationBuilder.CreateTable(
            name: "events",
            schema: "audit",
            columns: table => new
            {
                id = table.Column<long>(type: "bigint", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityAlwaysColumn),
                occurred_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                action = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                outcome = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                actor = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                actor_name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                client_id = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                target = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                reason = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                duration_ms = table.Column<double>(type: "double precision", nullable: true),
                trace_id = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_events", x => x.id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_events_action_occurred_at",
            schema: "audit",
            table: "events",
            columns: new[] { "action", "occurred_at" },
            descending: new[] { false, true });

        migrationBuilder.CreateIndex(
            name: "IX_events_actor_occurred_at",
            schema: "audit",
            table: "events",
            columns: new[] { "actor", "occurred_at" },
            descending: new[] { false, true });

        migrationBuilder.CreateIndex(
            name: "IX_events_occurred_at",
            schema: "audit",
            table: "events",
            column: "occurred_at",
            descending: new bool[0]);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "events",
            schema: "audit");
    }
}
