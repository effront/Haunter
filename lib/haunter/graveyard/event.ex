defmodule Haunter.Graveyard.Event do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "events" do
    field(:schema_version, :integer, default: 1)
    field(:event_id, :string)
    field(:source_id, :string)
    field(:source_event_id, :string)
    field(:occurred_at, :utc_datetime_usec)
    field(:ingested_at, :utc_datetime_usec)
    field(:event_type, :string)
    field(:category, :string)
    field(:asset_id, :binary_id)
    field(:actor, :map)
    field(:network, :map)
    field(:outcome, :string)
    field(:attributes, :map)
    field(:raw_ref, :string)
    field(:tags, {:array, :string}, default: [])
    field(:tenant_id, :string)
  end

  @required ~w(event_id source_id occurred_at ingested_at event_type tenant_id)a
  @optional ~w(schema_version source_event_id category asset_id actor network outcome attributes raw_ref tags)a

  def changeset(event, attrs) do
    event
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_number(:schema_version, greater_than: 0)
    |> unique_constraint(:event_id)
    |> foreign_key_constraint(:asset_id)
  end
end
