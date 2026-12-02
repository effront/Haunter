defmodule Haunter.Repo.Migrations.CreateAuditEntries do
  use Ecto.Migration

  def change do
    create table(:audit_entries, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :actor, :string, null: false
      add :action, :string, null: false
      add :entity_type, :string, null: false
      add :entity_id, :string, null: false
      add :change_summary, :map
      add :tenant_id, :string, null: false
      add :inserted_at, :utc_datetime_usec, null: false
    end

    create index(:audit_entries, [:tenant_id])
    create index(:audit_entries, [:entity_type, :entity_id])
    create index(:audit_entries, [:inserted_at])
  end
end
