ExUnit.start(exclude: [:integration, :property, :security, :slow])

# Sandbox mode is set to :manual so each test case can control its own checkout.
# DataCase and ApiCase handle this automatically in their setup blocks.
if Code.ensure_loaded?(Haunter.Repo) and Process.whereis(Haunter.Repo) do
  Ecto.Adapters.SQL.Sandbox.mode(Haunter.Repo, :manual)
end
