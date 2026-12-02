defmodule Haunter.Repo.Migrations.CreateReplayRuns do
  use Ecto.Migration

  def change do
    create table(:replay_runs, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :input_manifest, :map
      add :ruleset_hash, :string
      add :status, :string, default: "pending"
      add :results_namespace, :string
      add :started_at, :utc_datetime_usec
      add :completed_at, :utc_datetime_usec
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:replay_runs, [:tenant_id])
    create index(:replay_runs, [:status])
  end
end
