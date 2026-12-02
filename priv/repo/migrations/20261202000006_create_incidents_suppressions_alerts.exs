defmodule Haunter.Repo.Migrations.CreateIncidentsSuppressionsAlerts do
  use Ecto.Migration

  def change do
    create table(:incidents, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :title, :string, null: false
      add :priority, :string, default: "medium"
      add :state, :string, default: "new"
      add :assignee, :string
      add :opened_at, :utc_datetime_usec
      add :closed_at, :utc_datetime_usec
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:incidents, [:tenant_id])
    create index(:incidents, [:state])
    create index(:incidents, [:tenant_id, :state])

    create table(:suppressions, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :scope, :map, null: false
      add :reason, :text, null: false
      add :author, :string, null: false
      add :expires_at, :utc_datetime_usec
      add :active, :boolean, default: true
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:suppressions, [:tenant_id])
    create index(:suppressions, [:active, :tenant_id])

    create table(:alerts, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :rule_version_id, references(:rule_versions, type: :binary_id, on_delete: :nilify_all)
      add :event_ids, {:array, :string}, default: []
      add :severity, :string, null: false
      add :confidence, :float
      add :title, :string, null: false
      add :description, :text
      add :matched_predicates, :map
      add :status, :string, default: "new"
      add :incident_id, references(:incidents, type: :binary_id, on_delete: :nilify_all)
      add :suppression_id, references(:suppressions, type: :binary_id, on_delete: :nilify_all)
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:alerts, [:tenant_id])
    create index(:alerts, [:status])
    create index(:alerts, [:severity])
    create index(:alerts, [:incident_id])
    create index(:alerts, [:tenant_id, :status])
    create index(:alerts, [:inserted_at])
  end
end
