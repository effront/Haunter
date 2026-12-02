defmodule Haunter.Config.Settings do
  defstruct specter: %{},
            phantom: %{},
            nightmare: %{},
            eclipse: %{},
            graveyard: %{},
            oracle: %{}

  def load do
    %__MODULE__{
      specter: load_section(:specter),
      phantom: load_section(:phantom),
      nightmare: load_section(:nightmare),
      eclipse: load_section(:eclipse),
      graveyard: load_section(:graveyard),
      oracle: load_section(:oracle)
    }
  end

  def get(section, key, default \\ nil) do
    section
    |> load_section()
    |> Map.get(key, default)
  end

  defp load_section(section) do
    Application.get_env(:haunter, section, %{})
    |> Map.new()
  end
end
