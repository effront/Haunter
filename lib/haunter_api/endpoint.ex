defmodule HaunterApi.Endpoint do
  @moduledoc false
  use Plug.Router

  plug(Plug.RequestId)
  plug(Plug.Logger)

  plug(Plug.Parsers,
    parsers: [:json],
    pass: ["application/json"],
    json_decoder: Jason
  )

  plug(HaunterApi.Plugs.Auth)
  plug(HaunterApi.Plugs.Tenant)
  plug(HaunterApi.Plugs.RateLimiter)

  plug(:match)
  plug(:dispatch)

  forward("/", to: HaunterApi.Router)
end
