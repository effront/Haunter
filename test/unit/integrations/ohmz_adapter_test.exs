defmodule Haunter.Integrations.OhmZAdapterTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.OhmZAdapter
  alias Haunter.Integrations.OhmZAdapter.{ScanRecord, AssetObservation}

  @fixtures_dir Path.expand("../../fixtures", __DIR__)

  describe "normalize_ip/1" do
    test "converts u32 to dotted-quad" do
      assert {:ok, "192.168.1.10"} = OhmZAdapter.normalize_ip(3_232_235_786)
      assert {:ok, "10.0.0.10"} = OhmZAdapter.normalize_ip(167_772_170)
      assert {:ok, "0.0.0.0"} = OhmZAdapter.normalize_ip(0)
      assert {:ok, "255.255.255.255"} = OhmZAdapter.normalize_ip(0xFFFFFFFF)
    end

    test "passes through valid string IPs" do
      assert {:ok, "192.168.1.10"} = OhmZAdapter.normalize_ip("192.168.1.10")
      assert {:ok, "10.0.0.1"} = OhmZAdapter.normalize_ip("10.0.0.1")
    end

    test "accepts IPv6 strings" do
      assert {:ok, "::1"} = OhmZAdapter.normalize_ip("::1")
    end

    test "rejects invalid string IPs" do
      assert {:error, {:invalid_ip, "not.an.ip"}} = OhmZAdapter.normalize_ip("not.an.ip")
    end

    test "rejects out-of-range integers" do
      assert {:error, {:invalid_ip, -1}} = OhmZAdapter.normalize_ip(-1)
      assert {:error, {:invalid_ip, 0x1FFFFFFFF}} = OhmZAdapter.normalize_ip(0x1FFFFFFFF)
    end

    test "rejects non-ip types" do
      assert {:error, {:invalid_ip, :atom}} = OhmZAdapter.normalize_ip(:atom)
    end
  end

  describe "parse_scan_record/1" do
    test "parses complete record with u32 IP" do
      record = %{
        "ip" => 3_232_235_786,
        "port" => 443,
        "protocol" => "tcp",
        "status" => "open",
        "service" => "https",
        "version" => "nginx/1.25.3",
        "extra" => "Ubuntu",
        "tls" => true,
        "scripts" => "http-title: Dashboard | http-robots: 3 disallowed",
        "rtt_us" => 1250,
        "timestamp" => 1_732_886_400
      }

      assert {:ok, %ScanRecord{} = sr} = OhmZAdapter.parse_scan_record(record)
      assert sr.ip == "192.168.1.10"
      assert sr.port == 443
      assert sr.protocol == "tcp"
      assert sr.status == "open"
      assert sr.service == "https"
      assert sr.version == "nginx/1.25.3"
      assert sr.tls == true
      assert sr.scripts == "http-title: Dashboard | http-robots: 3 disallowed"
      assert sr.rtt_us == 1250
      assert sr.timestamp == 1_732_886_400
    end

    test "parses record with string IP" do
      record = %{
        "ip" => "10.0.0.10",
        "port" => 80,
        "protocol" => "tcp",
        "status" => "open",
        "rtt_us" => 100,
        "timestamp" => 1_732_886_400
      }

      assert {:ok, %ScanRecord{ip: "10.0.0.10"}} = OhmZAdapter.parse_scan_record(record)
    end

    test "handles null optional fields" do
      record = %{
        "ip" => 167_772_170,
        "port" => 3306,
        "protocol" => "tcp",
        "status" => "closed",
        "service" => nil,
        "version" => nil,
        "extra" => nil,
        "scripts" => nil,
        "tls" => false,
        "rtt_us" => 100,
        "timestamp" => 1_732_886_404
      }

      assert {:ok, %ScanRecord{} = sr} = OhmZAdapter.parse_scan_record(record)
      assert sr.service == nil
      assert sr.version == nil
      assert sr.tls == false
    end

    test "defaults tls to false when absent" do
      record = %{
        "ip" => "1.2.3.4",
        "port" => 80,
        "protocol" => "tcp",
        "status" => "open",
        "rtt_us" => 100,
        "timestamp" => 1_732_886_400
      }

      assert {:ok, %ScanRecord{tls: false}} = OhmZAdapter.parse_scan_record(record)
    end

    test "rejects invalid protocol" do
      record = %{
        "ip" => "1.2.3.4",
        "port" => 80,
        "protocol" => "icmp",
        "status" => "open",
        "rtt_us" => 100,
        "timestamp" => 1_732_886_400
      }

      assert {:error, {:invalid_protocol, "icmp"}} = OhmZAdapter.parse_scan_record(record)
    end

    test "rejects invalid status" do
      record = %{
        "ip" => "1.2.3.4",
        "port" => 80,
        "protocol" => "tcp",
        "status" => "unknown",
        "rtt_us" => 100,
        "timestamp" => 1_732_886_400
      }

      assert {:error, {:invalid_status, "unknown"}} = OhmZAdapter.parse_scan_record(record)
    end

    test "rejects port out of range" do
      record = %{
        "ip" => "1.2.3.4",
        "port" => 70000,
        "protocol" => "tcp",
        "status" => "open",
        "rtt_us" => 100,
        "timestamp" => 1_732_886_400
      }

      assert {:error, :invalid_port} = OhmZAdapter.parse_scan_record(record)
    end

    test "rejects missing required field" do
      assert {:error, :missing_port} =
               OhmZAdapter.parse_scan_record(%{
                 "ip" => "1.2.3.4",
                 "protocol" => "tcp",
                 "status" => "open",
                 "rtt_us" => 100,
                 "timestamp" => 1_732_886_400
               })
    end

    test "rejects non-map input" do
      assert {:error, :invalid_record} = OhmZAdapter.parse_scan_record("not a map")
    end
  end

  describe "to_observation/1" do
    test "converts ScanRecord to AssetObservation" do
      rec = %ScanRecord{
        ip: "192.168.1.10",
        port: 443,
        protocol: "tcp",
        status: "open",
        service: "https",
        version: "nginx/1.25.3",
        extra: "Ubuntu",
        tls: true,
        scripts: "http-title: Dashboard",
        rtt_us: 1250,
        timestamp: 1_732_886_400
      }

      obs = OhmZAdapter.to_observation(rec)
      assert %AssetObservation{} = obs
      assert obs.ip == "192.168.1.10"
      assert obs.port == 443
      assert obs.tls == true
      assert %DateTime{} = obs.observed_at
      assert obs.raw_record == rec
    end

    test "parses scripts string into list in observation" do
      rec = %ScanRecord{
        ip: "1.2.3.4",
        port: 80,
        protocol: "tcp",
        status: "open",
        tls: false,
        scripts: "http-title: Welcome | http-robots: 3 disallowed",
        rtt_us: 100,
        timestamp: 1_732_886_400
      }

      obs = OhmZAdapter.to_observation(rec)
      assert is_list(obs.scripts)
      assert length(obs.scripts) == 2
    end

    test "converts timestamp to DateTime" do
      rec = %ScanRecord{
        ip: "1.2.3.4",
        port: 80,
        protocol: "tcp",
        status: "open",
        tls: false,
        rtt_us: 100,
        timestamp: 0
      }

      obs = OhmZAdapter.to_observation(rec)
      assert obs.observed_at == ~U[1970-01-01 00:00:00Z]
    end
  end

  describe "parse_scripts/1" do
    test "returns empty list for nil" do
      assert [] = OhmZAdapter.parse_scripts(nil)
    end

    test "returns empty list for empty string" do
      assert [] = OhmZAdapter.parse_scripts("")
    end

    test "parses single script" do
      result = OhmZAdapter.parse_scripts("http-title: Dashboard")
      assert [%{name: "http-title", result: "Dashboard"}] = result
    end

    test "parses multiple pipe-delimited scripts" do
      result =
        OhmZAdapter.parse_scripts(
          "http-title: Dashboard | http-robots: 3 disallowed | http-server-header: nginx"
        )

      assert length(result) == 3
      assert Enum.at(result, 0).name == "http-title"
      assert Enum.at(result, 1).name == "http-robots"
      assert Enum.at(result, 2).name == "http-server-header"
    end

    test "handles script with no result" do
      result = OhmZAdapter.parse_scripts("http-open-proxy")
      assert [%{name: "http-open-proxy", result: nil}] = result
    end
  end

  describe "import_file/2" do
    test "imports JSON fixture with u32 IPs" do
      path = Path.join(@fixtures_dir, "ohmz_scan.json")
      assert {:ok, result} = OhmZAdapter.import_file(path)
      assert result.observations >= 3
      assert MapSet.size(result.assets) >= 1
    end

    test "imports NDJSON fixture" do
      path = Path.join(@fixtures_dir, "ohmz_scan.ndjson")
      assert {:ok, result} = OhmZAdapter.import_file(path)
      assert result.observations >= 3
    end

    test "imports string-IP JSON fixture" do
      path = Path.join(@fixtures_dir, "ohmz_scan_string_ips.json")
      assert {:ok, result} = OhmZAdapter.import_file(path)
      assert result.observations == 6
      assert MapSet.size(result.assets) == 2
    end

    test "returns error for nonexistent file" do
      assert {:error, {:file_error, :enoent}} =
               OhmZAdapter.import_file("/tmp/does_not_exist.json")
    end

    test "returns error for empty file" do
      path = Path.join(System.tmp_dir!(), "empty_ohmz_#{System.unique_integer([:positive])}.json")
      File.write!(path, "")

      try do
        assert {:error, :empty_file} = OhmZAdapter.import_file(path)
      after
        File.rm(path)
      end
    end
  end
end
