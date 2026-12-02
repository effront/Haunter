defmodule Haunter.Oracle.CoverageRun do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "coverage_runs" do
    field(:assessment_id, :string)
    field(:assessment_manifest, :map)
    field(:window_start, :utc_datetime_usec)
    field(:window_end, :utc_datetime_usec)
    field(:results, :map)
    field(:status, :string, default: "pending")
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(assessment_id tenant_id)a
  @optional ~w(assessment_manifest window_start window_end results status)a
  @valid_statuses ~w(pending running completed failed)

  def changeset(run, attrs) do
    run
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:status, @valid_statuses)
  end
end
