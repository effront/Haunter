defmodule Haunter.Repo do
  use Ecto.Repo,
    otp_app: :haunter,
    adapter: Ecto.Adapters.Postgres
end
