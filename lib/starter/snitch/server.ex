defmodule Opensnitch.Snitch.Server do
  use GRPC.Server, service: Protocol.UI.Service

  alias Opensnitch.Snitch.IpLookup

  @prompt_timeout_ms 15_000

  def subscribe(client_config, _stream) do
    # Return default daemon configuration on initial handshake
    client_config
  end

  def ping(request, _stream) do
    events =
      ((request.stats && request.stats.events) || [])
      |> Enum.map(fn event ->
        conn = event.connection

        %{
          id: "#{conn.process_id}-#{conn.dst_ip}-#{conn.dst_port}-#{event.time}",
          time: event.time,
          process: conn.process_path,
          args: Enum.join(conn.process_args || [], " "),
          pid: conn.process_id,
          protocol: conn.protocol,
          dst_host: if(conn.dst_host != "", do: conn.dst_host, else: conn.dst_ip),
          dst_ip: conn.dst_ip,
          dst_port: conn.dst_port,
          owner: IpLookup.fast_asn(conn.dst_ip),
          action: (event.rule && event.rule.action) || "unknown"
        }
      end)

    if events != [] do
      Phoenix.PubSub.broadcast(Opensnitch.PubSub, "snitch:events", {:new_events, events})
    end

    %Protocol.PingReply{id: request.id}
  end

  def ask_rule(conn, _stream) do
    prompt_id = System.unique_integer([:positive]) |> Integer.to_string()

    prompt = %{
      prompt_id: prompt_id,
      reply_pid: self(),
      process: conn.process_path,
      args: Enum.join(conn.process_args || [], " "),
      pid: conn.process_id,
      protocol: conn.protocol,
      dst_host: if(conn.dst_host != "", do: conn.dst_host, else: conn.dst_ip),
      dst_ip: conn.dst_ip,
      dst_port: conn.dst_port,
      owner: IpLookup.fast_asn(conn.dst_ip)
    }

    Phoenix.PubSub.broadcast(Opensnitch.PubSub, "snitch:events", {:ask_rule, prompt})

    receive do
      {:rule_decision, ^prompt_id, decision} ->
        build_rule(conn, decision)
    after
      @prompt_timeout_ms ->
        build_rule(conn, %{action: "deny", duration: "once", target: :process})
    end
  end

  def post_alert(_alert, _stream), do: %Protocol.MsgResponse{}

  def notifications(req_stream, reply_stream) do
    Opensnitch.Snitch.RuleManager.register_stream(reply_stream)

    try do
      Enum.each(req_stream, fn _reply -> :ok end)
    after
      Opensnitch.Snitch.RuleManager.unregister_stream()
    end
  end

  defp build_rule(conn, %{action: action, duration: duration, target: target}) do
    {operand, data} =
      case target do
        :host when conn.dst_host != "" -> {"dest.host", conn.dst_host}
        :ip -> {"dest.ip", conn.dst_ip}
        _ -> {"process.path", conn.process_path}
      end

    attrs = %{
      name: "phoenix-#{action}-#{target}-#{:erlang.phash2({operand, data})}",
      enabled: true,
      precedence: false,
      action: action,
      duration: duration,
      operator_type: "simple",
      operand: operand,
      data: data,
      sensitive: false
    }

    if duration == "always" do
      {:ok, saved_rule} = Opensnitch.Snitch.RuleManager.save_and_push_rule(attrs)
      Opensnitch.Snitch.Rule.to_proto(saved_rule)
    else
      struct(
        Protocol.Rule,
        Map.put(attrs, :operator, %Protocol.Operator{
          type: "simple",
          operand: operand,
          data: data,
          sensitive: false
        })
      )
    end
  end
end
