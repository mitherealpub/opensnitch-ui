account_id = System.fetch_env!("MAXMIND_ACCOUNT_ID")
license_key = System.fetch_env!("MAXMIND_LICENSE_KEY")
target_dir = System.get_env("GEOLITE2_DIR") || "/var/lib/snitch-phoenix"
target_file = Path.join(target_dir, "GeoLite2-ASN.mmdb")

File.mkdir_p!(target_dir)

tmp_dir = Path.join(System.tmp_dir!(), "geolite2_#{System.unique_integer([:positive])}")
File.mkdir_p!(tmp_dir)
tar_path = Path.join(tmp_dir, "GeoLite2-ASN.tar.gz")

url = "https://maxmind.com"
auth_header = "Basic " <> Base.encode64("#{account_id}:#{license_key}")

IO.puts("Downloading latest GeoLite2-ASN database from MaxMind...")

try do
  case Req.get(url, headers: [{"authorization", auth_header}], into: File.stream!(tar_path)) do
    {:ok, %{status: 200}} ->
      IO.puts("Extracting archive...")
      {_, 0} = System.cmd("tar", ["-xzf", tar_path, "-C", tmp_dir])

      mmdb_source =
        Path.wildcard(Path.join(tmp_dir, "**/GeoLite2-ASN.mmdb"))
        |> List.first()

      unless mmdb_source do
        Mix.raise("GeoLite2-ASN.mmdb not found inside downloaded archive.")
      end

      # Atomic move via staging file in target directory so Geolix never reads a partial file
      staged_file = target_file <> ".tmp"
      File.cp!(mmdb_source, staged_file)
      File.rename!(staged_file, target_file)

      IO.puts("Updated #{target_file} successfully.")

    {:ok, %{status: status}} ->
      Mix.raise("MaxMind download failed with HTTP #{status}. Check MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY.")

    {:error, reason} ->
      Mix.raise("Download error: #{inspect(reason)}")
  end
after
  File.rm_rf!(tmp_dir)
end
