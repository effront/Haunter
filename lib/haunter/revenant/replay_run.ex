defmodule Haunter.Revenant.ReplayRun do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "replay_runs" do
    field(:input_manifest, :map)
    field(:ruleset_hash, :string)
    field(:status, :string, default: "pending")
    field(:results_namespace, :string)
    field(:started_at, :utc_datetime_usec)
    field(:completed_at, :utc_datetime_usec)
    field(:metadata, :map)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(tenant_id)a
  @optional ~w(input_manifest ruleset_hash status results_namespace started_at completed_at metadata)a
  @valid_statuses ~w(pending running completed failed)

  def changeset(run, attrs) do
    run
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:status, @valid_statuses)
  end
end
