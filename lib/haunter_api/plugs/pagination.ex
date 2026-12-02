defmodule HaunterApi.Plugs.Pagination do
  @moduledoc false

  @default_page_size 50
  @max_page_size 500

  defstruct [:cursor, :page_size]

  def parse(params) do
    page_size =
      params
      |> Map.get("page_size", to_string(@default_page_size))
      |> parse_int(@default_page_size)
      |> min(@max_page_size)
      |> max(1)

    cursor = decode_cursor(Map.get(params, "page_token"))

    %__MODULE__{cursor: cursor, page_size: page_size}
  end

  def encode_cursor(nil), do: nil

  def encode_cursor(value) do
    value
    |> to_string()
    |> Base.url_encode64(padding: false)
  end

  def decode_cursor(nil), do: nil

  def decode_cursor(token) do
    case Base.url_decode64(token, padding: false) do
      {:ok, value} -> value
      :error -> nil
    end
  end

  def build_meta(items, page_size) when is_list(items) do
    if length(items) > page_size do
      last = items |> Enum.take(page_size) |> List.last()
      next = if last, do: encode_cursor(extract_id(last)), else: nil
      %{next_cursor: next, page_size: page_size}
    else
      %{next_cursor: nil, page_size: page_size}
    end
  end

  defp extract_id(%{id: id}), do: id
  defp extract_id(other), do: other

  defp parse_int(val, default) when is_binary(val) do
    case Integer.parse(val) do
      {n, ""} -> n
      _ -> default
    end
  end

  defp parse_int(_, default), do: default
end
