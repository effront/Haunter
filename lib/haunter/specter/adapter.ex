defmodule Haunter.Specter.Adapter do
  @type config :: map()
  @type checkpoint :: term()
  @type event :: map()

  @callback validate_config(config()) :: :ok | {:error, term()}
  @callback read_events(config(), checkpoint()) ::
              {:ok, [event()], checkpoint()} | {:error, term()}
  @callback health(config()) :: :ok | {:error, term()}
end
