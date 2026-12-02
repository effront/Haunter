defmodule Haunter.Graveyard.Dedup do
  @moduledoc false

  defstruct seen: MapSet.new()

  def new, do: %__MODULE__{}

  def check(%__MODULE__{} = dedup, event) do
    key = compute_key(event)

    if MapSet.member?(dedup.seen, key) do
      {dedup, :duplicate}
    else
      {%{dedup | seen: MapSet.put(dedup.seen, key)}, :new}
    end
  end

  def compute_key(%{source_id: source_id, source_event_id: sev_id})
      when is_binary(source_id) and is_binary(sev_id) do
    "#{source_id}:#{sev_id}"
  end

  def compute_key(%{source_id: source_id} = event) when is_binary(source_id) do
    content =
      event
      |> Map.drop([:event_id])
      |> :erlang.term_to_binary()

    hash = :crypto.hash(:sha256, content) |> Base.encode16(case: :lower)
    "hash:#{hash}"
  end

  def compute_key(event) do
    content = :erlang.term_to_binary(event)
    hash = :crypto.hash(:sha256, content) |> Base.encode16(case: :lower)
    "hash:#{hash}"
  end
end
