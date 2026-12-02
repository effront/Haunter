defmodule Haunter.Eclipse.Notification do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :alert]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "notifications" do
    belongs_to(:alert, Haunter.Eclipse.Alert)
    field(:channel, :string)
    field(:payload, :map)
    field(:status, :string, default: "pending")
    field(:attempts, :integer, default: 0)
    field(:idempotency_key, :string)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(channel tenant_id)a
  @optional ~w(alert_id payload status attempts idempotency_key)a
  @valid_channels ~w(webhook email slack)
  @valid_statuses ~w(pending sent failed)

  def changeset(notification, attrs) do
    notification
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:channel, @valid_channels)
    |> validate_inclusion(:status, @valid_statuses)
    |> validate_number(:attempts, greater_than_or_equal_to: 0)
    |> unique_constraint(:idempotency_key)
    |> foreign_key_constraint(:alert_id)
  end
end
