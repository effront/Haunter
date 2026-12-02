defmodule Haunter.Repo.Migrations.CreateIndicators do
  use Ecto.Migration

  def change do
    create table(:indicators, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :type, :string, null: false
      add :value, :string, null: false
      add :source, :string
      add :confidence, :float
      add :expires_at, :utc_datetime_usec
      add :provenance, :map
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:indicators, [:type, :value, :tenant_id])
    create index(:indicators, [:tenant_id])
    create index(:indicators, [:type, :tenant_id])
  end
end
