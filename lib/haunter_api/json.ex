defmodule HaunterApi.JSON do
  @moduledoc false
  import Plug.Conn

  def success(conn, data, status \\ 200) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(%{data: data}))
  end

  def error(conn, message, status) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(%{error: %{message: message, status: status}}))
  end

  def paginated(conn, data, %{next_cursor: next_cursor, page_size: page_size}) do
    body = %{
      data: data,
      pagination: %{
        next_cursor: next_cursor,
        page_size: page_size,
        has_more: next_cursor != nil
      }
    }

    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, Jason.encode!(body))
  end

  def backend_result(conn, type, data, metadata) do
    request_id =
      conn.assigns[:request_id] || Plug.Conn.get_resp_header(conn, "x-request-id") |> List.first()

    body = %{
      schema_version: "1.0.0",
      backend: "haunter",
      type: type,
      request_id: request_id,
      data: data,
      metadata: metadata
    }

    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, Jason.encode!(body))
  end
end
