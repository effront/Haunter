defmodule Haunter.Wraith.Indicator do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "indicators" do
    field(:type, :string)
    field(:value, :string)
    field(:source, :string)
    field(:confidence, :float)
    field(:expires_at, :utc_datetime_usec)
    field(:provenance, :map)
    field(:metadata, :map)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(type value tenant_id)a
  @optional ~w(source confidence expires_at provenance metadata)a
  @valid_types ~w(ip domain hash url)

  def changeset(indicator, attrs) do
    indicator
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:type, @valid_types)
    |> validate_number(:confidence, greater_than_or_equal_to: 0.0, less_than_or_equal_to: 1.0)
    |> unique_constraint([:type, :value, :tenant_id])
  end

  def matches?(ioc, event, opts \\ []) do
    if expired?(ioc) do
      false
    else
      field = Keyword.get(opts, :field, "value")
      actual = resolve_field(event, field)
      normalized_ioc = normalize(Map.get(ioc, :type, ""), to_string(Map.get(ioc, :value, "")))

      normalized_actual =
        if actual, do: normalize(Map.get(ioc, :type, ""), to_string(actual)), else: nil

      normalized_ioc == normalized_actual
    end
  end

  def check(ioc, event, opts \\ []) do
    if matches?(ioc, event, opts) do
      result = %{
        source: Map.get(ioc, :source),
        confidence: Map.get(ioc, :confidence),
        matched_at: DateTime.utc_now(),
        indicator_id: Map.get(ioc, :indicator_id) || Map.get(ioc, :id),
        type: Map.get(ioc, :type),
        value: Map.get(ioc, :value)
      }

      {:match, result}
    else
      :no_match
    end
  end

  def normalize("ip", value), do: String.trim(value)
  def normalize("domain", value), do: value |> String.trim() |> String.downcase()
  def normalize("sha256", value), do: value |> String.trim() |> String.downcase()
  def normalize("hash", value), do: value |> String.trim() |> String.downcase()
  def normalize("url", value), do: String.trim(value)
  def normalize(_, value), do: String.trim(value)

  def dedup(indicators) when is_list(indicators) do
    indicators
    |> Enum.group_by(fn ioc -> {Map.get(ioc, :type), Map.get(ioc, :value)} end)
    |> Enum.map(fn {_key, group} ->
      Enum.max_by(group, fn ioc -> Map.get(ioc, :confidence, 0) end)
    end)
  end

  defp expired?(ioc) do
    case Map.get(ioc, :expires_at) do
      nil -> false
      %DateTime{} = exp -> DateTime.compare(exp, DateTime.utc_now()) == :lt
      _ -> false
    end
  end

  defp resolve_field(event, field) when is_binary(field) do
    path = String.split(field, ".")
    get_in_path(event, path)
  end

  defp get_in_path(map, [key]) when is_map(map) do
    Map.get(map, key) || Map.get(map, String.to_existing_atom(key))
  rescue
    ArgumentError -> nil
  end

  defp get_in_path(map, [key | rest]) when is_map(map) do
    val =
      Map.get(map, key) ||
        try do
          Map.get(map, String.to_existing_atom(key))
        rescue
          ArgumentError -> nil
        end

    if is_map(val), do: get_in_path(val, rest), else: nil
  end

  defp get_in_path(_, _), do: nil
end
