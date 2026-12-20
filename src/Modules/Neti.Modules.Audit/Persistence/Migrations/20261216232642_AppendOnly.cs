using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Neti.Modules.Audit.Persistence.Migrations;

/// <inheritdoc />
public partial class _20261216232642_AppendOnly : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            CREATE FUNCTION audit.refuse_event_change() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_OP = 'DELETE' AND OLD.occurred_at < now() - interval '30 days' THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'audit.events is append-only: rows are never updated, and deleted only after 30 days'
                    USING ERRCODE = 'insufficient_privilege';
            END $$;

            CREATE FUNCTION audit.refuse_event_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'audit.events is append-only: it cannot be truncated' USING ERRCODE = 'insufficient_privilege';
            END $$;

            CREATE TRIGGER events_append_only BEFORE UPDATE OR DELETE ON audit.events
                FOR EACH ROW EXECUTE FUNCTION audit.refuse_event_change();
            CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON audit.events
                FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_event_truncate();
            """);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            DROP TRIGGER IF EXISTS events_no_truncate ON audit.events;
            DROP TRIGGER IF EXISTS events_append_only ON audit.events;
            DROP FUNCTION IF EXISTS audit.refuse_event_truncate();
            DROP FUNCTION IF EXISTS audit.refuse_event_change();
            """);
    }
}
