defmodule Haunter.Eclipse.Incident do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :alerts]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "incidents" do
    field(:title, :string)
    field(:priority, :string, default: "medium")
    field(:state, :string, default: "new")
    field(:assignee, :string)
    field(:opened_at, :utc_datetime_usec)
    field(:closed_at, :utc_datetime_usec)
    field(:metadata, :map)
    field(:tenant_id, :string)

    has_many(:alerts, Haunter.Eclipse.Alert)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(title tenant_id)a
  @optional ~w(priority state assignee opened_at closed_at metadata)a
  @valid_priorities ~w(low medium high urgent)
  @valid_states ~w(new investigating contained resolved closed)

  def changeset(incident, attrs) do
    incident
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:priority, @valid_priorities)
    |> validate_inclusion(:state, @valid_states)
  end
end
