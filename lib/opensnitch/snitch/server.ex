defmodule Opensnitch.Snitch.Server do
  use GRPC.Server, service: Protocol.UI.Service

  alias Opensnitch.Snitch.IpLookup

  @prompt_timeout_ms 30_000

  def ping(req, _stream) do
    events =
      Enum.map(req.stats.events || [], fn ev ->
        conn = ev.connection

        %{
          time: ev.time,
          process: conn.process_path,
          args: Enum.join(conn.process_args || [], " "),
          pid: conn.process_id,
          protocol: conn.protocol,
          dst_host: if(conn.dst_host != "", do: conn.dst_host, else: conn.dst_ip),
          dst_ip: conn.dst_ip,
          dst_port: conn.dst_port,
          action: ev.rule.action,
          rule_name: ev.rule.name,
          owner: IpLookup.fast_asn(conn.dst_ip)
        }
      end)

    if events != [] do
      Phoenix.PubSub.broadcast(Opensnitch.PubSub, "snitch:events", {:new_events, events})
    end

    %Protocol.PingReply{id: req.id}
  end

  def ask_rule(conn, _stream) do
    prompt_id = System.unique_integer([:positive]) |> Integer.to_string()

    prompt = %{
      ref: {self(), prompt_id},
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

  def subscribe(client_config, _stream) do
    client_config
  end

  def notifications(req_stream, out_stream) do
    Opensnitch.Snitch.RuleManager.register_stream(out_stream)

    try do
      Enum.each(req_stream, fn _reply -> :ok end)
    after
      Opensnitch.Snitch.RuleManager.unregister_stream()
    end
  end

  defp build_rule(conn, %{action: action, duration: duration} = decision) do
    {operand, data, target_label} =
      case decision do
        %{operand: operand, data: data} ->
          {operand, data, String.replace(operand, ".", "-")}

        %{target: :host} when conn.dst_host != "" ->
          {"dest.host", conn.dst_host, "host"}

        %{target: :ip} ->
          {"dest.ip", conn.dst_ip, "ip"}

        _ ->
          {"process.path", conn.process_path, "process"}
      end

    attrs = %{
      name: "phoenix-#{action}-#{target_label}-#{:erlang.phash2({operand, data})}",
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
