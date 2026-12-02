defmodule Haunter.Repo.Migrations.CreateAssets do
  use Ecto.Migration

  def change do
    create table(:assets, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :external_id, :string
      add :identifiers, :map
      add :owner, :string
      add :criticality, :float
      add :first_seen, :utc_datetime_usec
      add :last_seen, :utc_datetime_usec
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:assets, [:tenant_id])
    create index(:assets, [:external_id, :tenant_id])
  end
end
