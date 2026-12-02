defmodule Haunter.Repo.Migrations.CreateFindings do
  use Ecto.Migration

  def change do
    create table(:findings, primary_key: false) do
      add :id, :binary_id, primary_key: true
      add :external_id, :string
      add :source, :string, null: false
      add :asset_id, references(:assets, type: :binary_id, on_delete: :nilify_all)
      add :module, :string
      add :endpoint, :string
      add :title, :string, null: false
      add :severity, :string, null: false
      add :evidence, :text
      add :impact, :text
      add :reproduction, :text
      add :recommendation, :text
      add :cwe_id, :string
      add :cwe_title, :string
      add :cvss_vector, :string
      add :cvss_score, :float
      add :confidence, :string
      add :validation_status, :string
      add :status, :string, default: "open"
      add :imported_at, :utc_datetime_usec
      add :scan_timestamp, :utc_datetime_usec
      add :metadata, :map
      add :tenant_id, :string, null: false

      timestamps(type: :utc_datetime_usec)
    end

    create index(:findings, [:asset_id])
    create index(:findings, [:tenant_id])
    create index(:findings, [:severity])
    create index(:findings, [:status])
    create unique_index(:findings, [:external_id, :tenant_id])
  end
end
