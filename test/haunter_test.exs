defmodule HaunterTest do
  use ExUnit.Case
  doctest Haunter

  test "greets the world" do
    assert Haunter.hello() == :world
  end
end
