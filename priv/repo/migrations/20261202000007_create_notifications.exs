defmodule Haunter.Repo.Migrations.CreateNotifications do
  use Ecto.Migration

  def change do
    create table(:notifications, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :alert_id, references(:alerts, type: :binary_id, on_delete: :nilify_all)
      add :channel, :string, null: false
      add :payload, :map
      add :status, :string, default: "pending"
      add :attempts, :integer, default: 0
      add :idempotency_key, :string
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create unique_index(:notifications, [:idempotency_key])
    create index(:notifications, [:alert_id])
    create index(:notifications, [:status])
    create index(:notifications, [:tenant_id])
  end
end
