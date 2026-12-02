defmodule Haunter.Wraith.IndicatorTest do
  use ExUnit.Case, async: true

  alias Haunter.Wraith.Indicator

  import Haunter.Factory

  describe "matching" do
    test "exact IP match" do
      ioc = build(:indicator, type: "ip", value: "198.51.100.1")
      event = %{network: %{"source_ip" => "198.51.100.1"}}
      assert Indicator.matches?(ioc, event, field: "network.source_ip")
    end

    test "exact domain match" do
      ioc = build(:indicator, type: "domain", value: "evil.example.com")
      event = %{attributes: %{"domain" => "evil.example.com"}}
      assert Indicator.matches?(ioc, event, field: "attributes.domain")
    end

    test "hash match (SHA-256)" do
      ioc = build(:indicator, type: "sha256", value: "abc123def456")
      event = %{attributes: %{"file_hash" => "abc123def456"}}
      assert Indicator.matches?(ioc, event, field: "attributes.file_hash")
    end

    test "no substring false positives" do
      ioc = build(:indicator, type: "ip", value: "10.0.0.1")
      event = %{network: %{"source_ip" => "10.0.0.100"}}
      refute Indicator.matches?(ioc, event, field: "network.source_ip")
    end

    test "expired indicator does not match" do
      ioc =
        build(:indicator,
          expires_at: DateTime.add(DateTime.utc_now(), -3600, :second)
        )

      event = %{network: %{"source_ip" => ioc.value}}
      refute Indicator.matches?(ioc, event, field: "network.source_ip")
    end

    test "active indicator matches" do
      ioc =
        build(:indicator,
          expires_at: DateTime.add(DateTime.utc_now(), 3600, :second)
        )

      event = %{network: %{"source_ip" => ioc.value}}
      assert Indicator.matches?(ioc, event, field: "network.source_ip")
    end
  end

  describe "normalization" do
    test "IP indicators are normalized" do
      assert Indicator.normalize("ip", "  198.51.100.1  ") == "198.51.100.1"
    end

    test "domain indicators are lowercased" do
      assert Indicator.normalize("domain", "Evil.Example.COM") == "evil.example.com"
    end

    test "hash indicators are lowercased" do
      assert Indicator.normalize("sha256", "ABC123DEF") == "abc123def"
    end
  end

  describe "deduplication" do
    test "duplicate indicators are merged" do
      ioc1 = build(:indicator, value: "198.51.100.1", confidence: 0.7)
      ioc2 = build(:indicator, value: "198.51.100.1", confidence: 0.9)

      merged = Indicator.dedup([ioc1, ioc2])
      assert length(merged) == 1
      assert hd(merged).confidence >= 0.9
    end
  end

  describe "provenance" do
    test "match result includes provenance" do
      ioc = build(:indicator, source: "local-feed", confidence: 0.9)
      event = %{network: %{"source_ip" => ioc.value}}

      {:match, result} = Indicator.check(ioc, event, field: "network.source_ip")
      assert result.source == "local-feed"
      assert result.confidence == 0.9
      assert %DateTime{} = result.matched_at
    end
  end
end
