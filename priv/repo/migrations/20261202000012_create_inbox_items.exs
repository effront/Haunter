defmodule Haunter.Repo.Migrations.CreateInboxItems do
  use Ecto.Migration

  def change do
    create table(:inbox_items, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :payload, :map, null: false
      add :source_id, :string, null: false
      add :status, :string, default: "pending"
      add :attempts, :integer, default: 0
      add :max_attempts, :integer, default: 3
      add :lease_owner, :string
      add :lease_expires_at, :utc_datetime_usec
      add :error_reason, :text
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:inbox_items, [:status])
    create index(:inbox_items, [:tenant_id])
    create index(:inbox_items, [:status, :lease_expires_at])
    create index(:inbox_items, [:source_id])
  end
end
