defmodule Haunter.Oracle.AssetObservation do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :asset]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "asset_observations" do
    belongs_to(:asset, Haunter.Oracle.Asset)
    field(:source, :string)
    field(:observed_at, :utc_datetime_usec)
    field(:ip, :string)
    field(:port, :integer)
    field(:protocol, :string)
    field(:status, :string)
    field(:service, :string)
    field(:version, :string)
    field(:extra, :string)
    field(:tls, :boolean)
    field(:scripts, :string)
    field(:rtt_us, :integer)
    field(:metadata, :map)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(source observed_at tenant_id)a
  @optional ~w(asset_id ip port protocol status service version extra tls scripts rtt_us metadata)a
  @valid_statuses ~w(open closed filtered)

  def changeset(observation, attrs) do
    observation
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:status, @valid_statuses)
    |> validate_number(:port, greater_than_or_equal_to: 0, less_than_or_equal_to: 65535)
    |> foreign_key_constraint(:asset_id)
  end
end
