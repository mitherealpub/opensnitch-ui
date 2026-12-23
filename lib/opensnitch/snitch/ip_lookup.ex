defmodule Opensnitch.Snitch.IpLookup do
  use GenServer

  @table :snitch_rdap_cache
  @mmdb_path "/var/lib/snitch-phoenix/GeoLite2-ASN.mmdb"
  @check_interval :timer.hours(6)

  def start_link(_opts), do: GenServer.start_link(__MODULE__, [], name: __MODULE__)

  @impl true
  def init(_) do
    :ets.new(@table, [:named_table, :public, read_concurrency: true])
    Process.send_after(self(), :check_mmdb_update, @check_interval)
    {:ok, %{mtime: get_mtime()}}
  end

  def lookup_owner(ip), do: fast_asn(ip)

  def fast_asn(ip) do
    case Geolix.lookup(ip, where: :asn) do
      %{autonomous_system_organization: org, autonomous_system_number: asn} ->
        "#{org} (AS#{asn})"

      _ ->
        "Private / Local Network"
    end
  end

  def lookup_rdap(ip), do: deep_rdap(ip)

  def deep_rdap(ip) do
    case :ets.lookup(@table, ip) do
      [{^ip, data}] ->
        {:ok, data}

      [] ->
        fetch_and_cache(ip)
    end
  end

  defp fetch_and_cache(ip) do
    case Req.get("https://rdap.org{ip}", receive_timeout: 5_000) do
      {:ok, %{status: 200, body: body}} when is_map(body) ->
        parsed = %{
          ip: ip,
          name: body["name"] || "Unknown",
          handle: body["handle"] || "N/A",
          country: body["country"] || "N/A",
          cidr: extract_cidr(body),
          entities: extract_entities(body["entities"] || [])
        }

        :ets.insert(@table, {ip, parsed})
        {:ok, parsed}

      {:ok, %{status: status}} ->
        {:error, "RDAP lookup returned HTTP #{status}"}

      {:error, reason} ->
        {:error, inspect(reason)}
    end
  end

  defp extract_cidr(%{"cidr0_cidrs" => [%{"v4prefix" => p, "length" => l} | _]}), do: "#{p}/#{l}"
  defp extract_cidr(%{"cidr0_cidrs" => [%{"v6prefix" => p, "length" => l} | _]}), do: "#{p}/#{l}"
  defp extract_cidr(_), do: "N/A"

  defp extract_entities(entities) do
    Enum.map(entities, fn ent ->
      roles = Enum.join(ent["roles"] || [], ", ")
      fn_name = find_vcard_field(ent["vcardArray"], "fn")
      email = find_vcard_field(ent["vcardArray"], "email")
      "#{fn_name || ent["handle"]} [#{roles}] #{if email, do: "(#{email})", else: ""}"
    end)
  end

  defp find_vcard_field(["vcard", fields], target) when is_list(fields) do
    Enum.find_value(fields, fn
      [^target, _, _, val] when is_binary(val) -> val
      _ -> nil
    end)
  end

  defp find_vcard_field(_, _), do: nil

  @impl true
  def handle_info(:check_mmdb_update, state) do
    current_mtime = get_mtime()

    if current_mtime && current_mtime != state.mtime do
      Geolix.reload_databases()
    end

    Process.send_after(self(), :check_mmdb_update, @check_interval)
    {:noreply, %{state | mtime: current_mtime}}
  end

  defp get_mtime do
    case File.stat(@mmdb_path) do
      {:ok, %{mtime: mtime}} -> mtime
      _ -> nil
    end
  end
end
