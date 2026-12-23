alias Opensnitch.Repo
alias Opensnitch.Snitch.Rule

IO.puts("Seeding baseline OpenSnitch firewall rules...")

baseline_rules = [
  %{
    name: "seed-allow-loopback",
    enabled: true,
    precedence: true,
    action: "allow",
    duration: "always",
    operator_type: "network",
    operand: "dest.network",
    data: "127.0.0.0/8",
    sensitive: false
  },
  %{
    name: "seed-allow-lan-rfc1918-10",
    enabled: true,
    precedence: false,
    action: "allow",
    duration: "always",
    operator_type: "network",
    operand: "dest.network",
    data: "10.0.0.0/8",
    sensitive: false
  },
  %{
    name: "seed-allow-lan-rfc1918-192",
    enabled: true,
    precedence: false,
    action: "allow",
    duration: "always",
    operator_type: "network",
    operand: "dest.network",
    data: "192.168.0.0/16",
    sensitive: false
  },
  %{
    name: "seed-allow-dns-port-53",
    enabled: true,
    precedence: false,
    action: "allow",
    duration: "always",
    operator_type: "simple",
    operand: "dest.port",
    data: "53",
    sensitive: false
  },
  %{
    name: "seed-allow-ntp-port-123",
    enabled: true,
    precedence: false,
    action: "allow",
    duration: "always",
    operator_type: "simple",
    operand: "dest.port",
    data: "123",
    sensitive: false
  }
]

Enum.each(baseline_rules, fn attrs ->
  %Rule{}
  |> Rule.changeset(attrs)
  |> Repo.insert!(on_conflict: :nothing, conflict_target: :name)
end)

IO.puts("Seeded #{length(baseline_rules)} baseline firewall rules.")

# Optional: Seed admin user if mix phx.gen.auth (Opensnitch.Accounts) is installed
if Code.ensure_loaded?(Opensnitch.Accounts) do
  email = System.get_env("ADMIN_EMAIL") || "admin@localhost"
  password = System.get_env("ADMIN_PASSWORD") || "ChangeMe123456!"

  case Opensnitch.Accounts.get_user_by_email(email) do
    nil ->
      {:ok, _user} = Opensnitch.Accounts.register_user(%{email: email, password: password})
      IO.puts("Created admin account: #{email}")

    _existing ->
      IO.puts("Admin account #{email} already exists, skipping.")
  end
end
