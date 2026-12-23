defmodule Opensnitch.Snitch.RuleManager do
  use GenServer
  import Ecto.Query

  alias Opensnitch.Repo
  alias Opensnitch.Snitch.Rule

  def start_link(_opts), do: GenServer.start_link(__MODULE__, %{stream: nil}, name: __MODULE__)

  def register_stream(stream), do: GenServer.cast(__MODULE__, {:register_stream, stream})
  def unregister_stream, do: GenServer.cast(__MODULE__, :unregister_stream)

  def list_rules do
    Repo.all(from r in Rule, order_by: [desc: r.inserted_at])
  end

  def create_rule(attrs), do: save_and_push_rule(attrs)

  def save_and_push_rule(attrs) do
    changeset = Rule.changeset(%Rule{}, attrs)

    with {:ok, rule} <- Repo.insert(changeset, on_conflict: :replace_all, conflict_target: :name) do
      push_notification(:ADD_RULE, [Rule.to_proto(rule)])
      broadcast_rules_updated()
      {:ok, rule}
    end
  end

  def answer_prompt({reply_pid, prompt_id}, decision) do
    send(reply_pid, {:rule_decision, prompt_id, decision})
    :ok
  end

  def toggle_rule(id) do
    rule = Repo.get!(Rule, id)
    {:ok, updated} = rule |> Rule.changeset(%{enabled: !rule.enabled}) |> Repo.update()

    notif_type = if updated.enabled, do: :ENABLE_RULE, else: :DISABLE_RULE
    push_notification(notif_type, [Rule.to_proto(updated)])
    broadcast_rules_updated()
    {:ok, updated}
  end

  def delete_rule(id) do
    rule = Repo.get!(Rule, id)
    {:ok, _} = Repo.delete(rule)
    push_notification(:DELETE_RULE, [Rule.to_proto(rule)])
    broadcast_rules_updated()
    :ok
  end

  def push_notification(type, proto_rules) do
    GenServer.cast(__MODULE__, {:send, type, proto_rules})
  end

  @impl true
  def init(state), do: {:ok, state}

  @impl true
  def handle_cast({:register_stream, stream}, state) do
    # Sync all persisted rules to opensnitchd immediately upon connection
    proto_rules = list_rules() |> Enum.map(&Rule.to_proto/1)

    if proto_rules != [] do
      send_to_stream(stream, :ADD_RULE, proto_rules)
    end

    {:noreply, %{state | stream: stream}}
  end

  def handle_cast(:unregister_stream, state), do: {:noreply, %{state | stream: nil}}

  def handle_cast({:send, _type, _rules}, %{stream: nil} = state) do
    {:noreply, state}
  end

  def handle_cast({:send, type, proto_rules}, %{stream: stream} = state) do
    send_to_stream(stream, type, proto_rules)
    {:noreply, state}
  end

  defp send_to_stream(stream, type, proto_rules) do
    notif = %Protocol.Notification{
      id: System.unique_integer([:positive]),
      type: type,
      rules: proto_rules
    }

    GRPC.Server.send_reply(stream, notif)
  end

  defp broadcast_rules_updated do
    Phoenix.PubSub.broadcast(Opensnitch.PubSub, "snitch:events", {:rules_updated, list_rules()})
  end
end
