stub_path = "lib/opensnitch/snitch/proto/ui_stubs.ex"
proto_dir = "priv/proto"
proto_file = Path.join(proto_dir, "ui.proto")
out_dir = "lib/opensnitch/snitch/proto"

# 1. Remove the temporary stub file if present
if File.exists?(stub_path) do
  File.rm!(stub_path)
  IO.puts("Removed temporary stubs: #{stub_path}")
end

File.mkdir_p!(proto_dir)
File.mkdir_p!(out_dir)

# 2. Ensure PATH includes Mix escripts so protoc finds protoc-gen-elixir
escripts_dir = Path.expand("~/.mix/escripts")
current_path = System.get_env("PATH") || ""
env_path = "#{escripts_dir}:#{current_path}"

# 3. Verify protoc and protoc-gen-elixir exist
unless System.find_executable("protoc") do
  Mix.raise("`protoc` not found. Install protobuf-compiler first.")
end

unless File.exists?(Path.join(escripts_dir, "protoc-gen-elixir")) or System.find_executable("protoc-gen-elixir") do
  IO.puts("Installing protoc-gen-elixir via Mix escript...")
  {_, 0} = System.cmd("mix", ["escript.install", "hex", "protobuf", "--force"], into: IO.stream())
end

# 4. Download ui.proto if not already placed in priv/proto/ui.proto
unless File.exists?(proto_file) do
  # Check if user placed it in the project root
  if File.exists?("ui.proto") do
    File.rename!("ui.proto", proto_file)
    IO.puts("Moved ./ui.proto -> #{proto_file}")
  else
    IO.puts("Downloading ui.proto from OpenSnitch repository...")
    url = "https://githubusercontent.com"

    case System.cmd("curl", ["-fL", url, "-o", proto_file]) do
      {_, 0} ->
        IO.puts("Saved #{proto_file}")

      _ ->
        Mix.raise("Download failed. Manually save OpenSnitch's ui.proto to #{proto_file} and re-run.")
    end
  end
end

# 5. Generate real Elixir structs & gRPC service definitions
IO.puts("Compiling #{proto_file} -> #{out_dir}/ui.pb.ex ...")

{output, exit_code} =
  System.cmd(
    "protoc",
    ["-I", proto_dir, "--elixir_out=plugins=grpc:#{out_dir}", proto_file],
    env: [{"PATH", env_path}],
    stderr_to_stdout: true
  )

if exit_code != 0 do
  Mix.raise("protoc failed:\n#{output}")
end

IO.puts("Generated #{out_dir}/ui.pb.ex successfully.")

# 6. Recompile the Elixir project
{_, 0} = System.cmd("mix", ["compile", "--force"], into: IO.stream())
IO.puts("Project compiled cleanly with real OpenSnitch protobuf definitions.")
