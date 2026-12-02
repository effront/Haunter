defmodule Haunter.Repo.Migrations.CreateAssetObservations do
  use Ecto.Migration

  def change do
    create table(:asset_observations, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :asset_id, references(:assets, type: :binary_id, on_delete: :nilify_all)
      add :source, :string, null: false
      add :observed_at, :utc_datetime_usec, null: false
      add :ip, :string
      add :port, :integer
      add :protocol, :string
      add :status, :string
      add :service, :string
      add :version, :string
      add :extra, :string
      add :tls, :boolean
      add :scripts, :string
      add :rtt_us, :integer
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:asset_observations, [:asset_id])
    create index(:asset_observations, [:tenant_id])
    create index(:asset_observations, [:ip, :port, :tenant_id])
    create index(:asset_observations, [:observed_at])
  end
end
