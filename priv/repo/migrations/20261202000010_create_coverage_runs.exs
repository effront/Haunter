defmodule Haunter.Repo.Migrations.CreateCoverageRuns do
  use Ecto.Migration

  def change do
    create table(:coverage_runs, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :assessment_id, :string, null: false
      add :assessment_manifest, :map
      add :window_start, :utc_datetime_usec
      add :window_end, :utc_datetime_usec
      add :results, :map
      add :status, :string, default: "pending"
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:coverage_runs, [:tenant_id])
    create index(:coverage_runs, [:assessment_id])
  end
end
