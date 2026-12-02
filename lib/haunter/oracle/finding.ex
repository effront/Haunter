defmodule Haunter.Oracle.Finding do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :asset]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "findings" do
    field(:external_id, :string)
    field(:source, :string)
    belongs_to(:asset, Haunter.Oracle.Asset)
    field(:module, :string)
    field(:endpoint, :string)
    field(:title, :string)
    field(:severity, :string)
    field(:evidence, :string)
    field(:impact, :string)
    field(:reproduction, :string)
    field(:recommendation, :string)
    field(:cwe_id, :string)
    field(:cwe_title, :string)
    field(:cvss_vector, :string)
    field(:cvss_score, :float)
    field(:confidence, :string)
    field(:validation_status, :string)
    field(:status, :string, default: "open")
    field(:imported_at, :utc_datetime_usec)
    field(:scan_timestamp, :utc_datetime_usec)
    field(:metadata, :map)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(source title severity tenant_id)a
  @optional ~w(external_id asset_id module endpoint evidence impact reproduction recommendation
               cwe_id cwe_title cvss_vector cvss_score confidence validation_status status
               imported_at scan_timestamp metadata)a
  @valid_severities ~w(CRITICAL HIGH MEDIUM LOW INFO)
  @valid_statuses ~w(open resolved accepted_risk false_positive)
  @valid_validation ~w(CONFIRMED FALSE_POSITIVE NEEDS_MANUAL ERROR)

  def changeset(finding, attrs) do
    finding
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:severity, @valid_severities)
    |> validate_inclusion(:status, @valid_statuses)
    |> maybe_validate_inclusion(:validation_status, @valid_validation)
    |> validate_number(:cvss_score, greater_than_or_equal_to: 0.0, less_than_or_equal_to: 10.0)
    |> unique_constraint(:external_id, name: :findings_external_id_tenant_id_index)
    |> foreign_key_constraint(:asset_id)
  end

  defp maybe_validate_inclusion(changeset, field, values) do
    case get_change(changeset, field) do
      nil -> changeset
      _ -> validate_inclusion(changeset, field, values)
    end
  end
end
