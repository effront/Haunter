defmodule Haunter.Repo.Migrations.CreateRuleVersions do
  use Ecto.Migration

  def change do
    create table(:rule_versions, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :rule_id, :string, null: false
      add :version, :integer, null: false
      add :hash, :string, null: false
      add :definition, :map, null: false
      add :status, :string, default: "draft"
      add :activated_at, :utc_datetime_usec
      add :deactivated_at, :utc_datetime_usec
      add :metadata, :map

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:rule_versions, [:rule_id, :version])
    create index(:rule_versions, [:rule_id])
    create index(:rule_versions, [:status])
  end
end
