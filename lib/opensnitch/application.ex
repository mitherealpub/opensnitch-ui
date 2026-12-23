defmodule Opensnitch.Application do
  # See https://hexdocs.pm/elixir/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    children = [
      OpensnitchWeb.Telemetry,
      Opensnitch.Repo,
      {DNSCluster, query: Application.get_env(:opensnitch, :dns_cluster_query) || :ignore},
      {Phoenix.PubSub, name: Opensnitch.PubSub},
      Opensnitch.Snitch.IpLookup,
      Opensnitch.Snitch.RuleManager,
      {GRPC.Server.Supervisor, endpoint: OpensnitchWeb.Endpoint, port: 50051, start_server: true},
      OpensnitchWeb.Endpoint
    ]

    # See https://hexdocs.pm/elixir/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Opensnitch.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    OpensnitchWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
