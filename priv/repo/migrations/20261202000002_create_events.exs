defmodule Haunter.Repo.Migrations.CreateEvents do
  use Ecto.Migration

  def change do
    create table(:events, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :schema_version, :integer, default: 1
      add :event_id, :string, null: false
      add :source_id, :string, null: false
      add :source_event_id, :string
      add :occurred_at, :utc_datetime_usec, null: false
      add :ingested_at, :utc_datetime_usec, null: false
      add :event_type, :string, null: false
      add :category, :string
      add :asset_id, references(:assets, type: :binary_id, on_delete: :nilify_all)
      add :actor, :map
      add :network, :map
      add :outcome, :string
      add :attributes, :map
      add :raw_ref, :string
      add :tags, {:array, :string}, default: []
      add :tenant_id, :string, null: false
    end

    create unique_index(:events, [:event_id])
    create index(:events, [:source_id])
    create index(:events, [:occurred_at])
    create index(:events, [:event_type])
    create index(:events, [:asset_id])
    create index(:events, [:tenant_id])
    create index(:events, [:tenant_id, :occurred_at])
    create index(:events, [:tenant_id, :source_id, :occurred_at])
  end
end
