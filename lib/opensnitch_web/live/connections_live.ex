defmodule OpensnitchWeb.ConnectionsLive do
  use OpensnitchWeb, :live_view

  alias Opensnitch.Snitch.{IpLookup, RuleManager}

  @max_events 100

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket), do: Phoenix.PubSub.subscribe(Opensnitch.PubSub, "snitch:events")

    rules = RuleManager.list_rules()

    {:ok,
     assign(socket,
       auth_mode: Application.get_env(:opensnitch, :auth_mode, :basic),
       events: [],
       prompt: nil,
       rules: rules,
       search: "",
       action_filter: "all",
       group_by_process: false,
       rdap_result: nil,
       rdap_error: nil,
       rule_form: %{
         "name" => "",
         "action" => "deny",
         "duration" => "always",
         "operator_type" => "simple",
         "operand" => "dest.host",
         "data" => ""
       }
     )}
  end

  @impl true
  def handle_info({:connection_event, event}, socket) do
    enriched = Map.put(event, :owner, IpLookup.lookup_owner(event.dst_ip))
    events = [enriched | socket.assigns.events] |> Enum.take(@max_events)
    {:noreply, assign(socket, events: events)}
  end

  @impl true
  def handle_info({:ask_rule, prompt}, socket) do
    enriched = Map.put(prompt, :owner, IpLookup.lookup_owner(prompt.dst_ip))
    {:noreply, assign(socket, prompt: enriched)}
  end

  @impl true
  def handle_info({:rules_updated, rules}, socket) do
    {:noreply, assign(socket, rules: rules)}
  end

  @impl true
  def handle_event("filter", %{"search" => search, "action_filter" => action_filter}, socket) do
    {:noreply, assign(socket, search: search, action_filter: action_filter)}
  end

  @impl true
  def handle_event("toggle_grouping", _params, socket) do
    {:noreply, assign(socket, group_by_process: !socket.assigns.group_by_process)}
  end

  @impl true
  def handle_event("clear_events", _params, socket) do
    {:noreply, assign(socket, events: [])}
  end

  @impl true
  def handle_event("whois", %{"ip" => ip}, socket) do
    case IpLookup.lookup_rdap(ip) do
      {:ok, info} ->
        {:noreply, assign(socket, rdap_result: info, rdap_error: nil)}

      {:error, reason} ->
        {:noreply,
         assign(socket, rdap_result: nil, rdap_error: "RDAP lookup failed: #{inspect(reason)}")}
    end
  end

  @impl true
  def handle_event("close_whois", _params, socket) do
    {:noreply, assign(socket, rdap_result: nil, rdap_error: nil)}
  end

  @impl true
  def handle_event(
        "decide",
        %{"action" => action, "duration" => duration, "target" => target},
        socket
      ) do
    prompt = socket.assigns.prompt

    if prompt do
      {operand, data} =
        case target do
          "process" -> {"process.path", prompt.process}
          "host" -> {"dest.host", prompt.dst_host}
          "ip" -> {"dest.ip", prompt.dst_ip}
        end

      RuleManager.answer_prompt(prompt.ref, %{
        action: action,
        duration: duration,
        operand: operand,
        data: data
      })
    end

    {:noreply, assign(socket, prompt: nil)}
  end

  @impl true
  def handle_event("quick_rule", %{"action" => action, "target" => target} = params, socket) do
    {operand, data} =
      case target do
        "process" -> {"process.path", params["process"]}
        "host" -> {"dest.host", params["host"]}
        "ip" -> {"dest.ip", params["ip"]}
      end

    if data != "" do
      RuleManager.create_rule(%{
        "name" => "Quick #{action}: #{data}",
        "action" => action,
        "duration" => "always",
        "operator_type" => "simple",
        "operand" => operand,
        "data" => data
      })
    end

    {:noreply, socket}
  end

  @impl true
  def handle_event("create_rule", %{"rule" => params}, socket) do
    case RuleManager.create_rule(params) do
      {:ok, _rule} ->
        {:noreply, put_flash(socket, :info, "Firewall rule saved & synced to opensnitchd.")}

      {:error, _changeset} ->
        {:noreply, put_flash(socket, :error, "Failed to save rule.")}
    end
  end

  @impl true
  def handle_event("toggle_rule", %{"id" => id}, socket) do
    RuleManager.toggle_rule(String.to_integer(id))
    {:noreply, socket}
  end

  @impl true
  def handle_event("delete_rule", %{"id" => id}, socket) do
    RuleManager.delete_rule(String.to_integer(id))
    {:noreply, socket}
  end

  defp filtered_events(events, search, action_filter) do
    q = String.downcase(String.trim(search))

    events
    |> Enum.filter(fn ev ->
      action_match = action_filter == "all" or ev.action == action_filter

      text_match =
        q == "" or
          String.contains?(String.downcase(ev.process), q) or
          String.contains?(String.downcase(ev.dst_host), q) or
          String.contains?(String.downcase(ev.dst_ip), q) or
          String.contains?(String.downcase(ev.owner), q) or
          String.contains?(to_string(ev.dst_port), q)

      action_match and text_match
    end)
  end

  defp grouped_by_process(events) do
    events
    |> Enum.group_by(& &1.process)
    |> Enum.map(fn {process, items} ->
      %{
        process: process,
        total_count: length(items),
        allowed_count: Enum.count(items, &(&1.action == "allow")),
        denied_count: Enum.count(items, &(&1.action != "allow")),
        unique_destinations: Enum.uniq_by(items, &{&1.dst_host, &1.dst_ip, &1.dst_port})
      }
    end)
    |> Enum.sort_by(& &1.total_count, :desc)
  end

  @impl true
  def render(assigns) do
    visible_events = filtered_events(assigns.events, assigns.search, assigns.action_filter)
    assigns = assign(assigns, :visible_events, visible_events)

    ~H"""
    <Layouts.app flash={@flash} current_scope={assigns[:current_scope]}>
    <div class="min-h-screen bg-gray-50 text-gray-900 font-sans">
      <!-- Account Header Bar (shown when AUTH_MODE=accounts) -->
      <div
        :if={@auth_mode == :accounts && assigns[:current_scope] && @current_scope.user}
        class="bg-slate-900 text-slate-100 border-b border-slate-800 px-6 py-2.5 text-xs"
      >
        <div class="max-w-7xl mx-auto flex items-center justify-between">
          <div class="flex items-center gap-2 text-slate-400">
            <span class="h-2 w-2 rounded-full bg-emerald-400"></span>
            <span>Signed in as</span>
            <span class="font-mono font-medium text-slate-200">{@current_scope.user.email}</span>
          </div>

          <div class="flex items-center gap-4">
            <.link navigate={~p"/?stay=1"} class="text-slate-400 hover:text-slate-200 transition">
              Status
            </.link>
            <.link href={~p"/users/settings"} class="text-slate-400 hover:text-slate-200 transition">
              Settings
            </.link>
            <.link
              href={~p"/users/log-out"}
              method="delete"
              class="rounded-md border border-slate-700 bg-slate-800 px-3 py-1 font-medium text-slate-200 hover:border-rose-500/50 hover:bg-rose-950/60 hover:text-rose-200 transition"
            >
              Log out
            </.link>
          </div>
        </div>
      </div>

      <div class="max-w-7xl mx-auto p-6 space-y-6">
        <div class="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 class="text-2xl font-bold text-gray-900">OpenSnitch Live Firewall</h1>
            <p class="text-xs text-gray-500">
              Showing {length(@visible_events)} of {length(@events)} buffered connections
            </p>
          </div>

          <div class="flex items-center gap-3">
            <button
              phx-click="toggle_grouping"
              class={[
                "px-3 py-1.5 rounded text-xs font-medium border transition",
                if(@group_by_process,
                  do: "bg-indigo-600 text-white border-indigo-600",
                  else: "bg-white text-gray-700 border-gray-300 hover:bg-gray-50"
                )
              ]}
            >
              {if @group_by_process, do: "View: Grouped by Process", else: "View: Flat Timeline"}
            </button>

            <button
              phx-click="clear_events"
              class="px-3 py-1.5 rounded text-xs font-medium bg-white text-gray-600 border border-gray-300 hover:bg-gray-50"
            >
              Clear Feed
            </button>

            <span class="text-xs font-mono bg-emerald-100 text-emerald-800 px-2.5 py-1.5 rounded">
              gRPC :50051
            </span>
          </div>
        </div>

        <form
          phx-change="filter"
          class="bg-white p-4 rounded-lg shadow-sm border flex flex-wrap gap-4 items-center"
        >
          <div class="flex-1 min-w-[240px]">
            <input
              type="text"
              name="search"
              value={@search}
              phx-debounce="150"
              placeholder="Filter by process, domain, IP, port, or ASN owner..."
              class="w-full rounded-md border-gray-300 text-sm focus:border-indigo-500 focus:ring-indigo-500"
            />
          </div>

          <div class="flex items-center gap-2">
            <label class="text-xs font-semibold text-gray-500 uppercase">Status:</label>
            <select name="action_filter" class="rounded-md border-gray-300 text-sm">
              <option value="all" selected={@action_filter == "all"}>All Traffic</option>
              <option value="allow" selected={@action_filter == "allow"}>Allowed Only</option>
              <option value="deny" selected={@action_filter == "deny"}>Denied Only</option>
            </select>
          </div>
        </form>

        <div :if={@prompt} class="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div class="bg-white rounded-lg shadow-xl max-w-lg w-full p-6 space-y-4 border-t-4 border-amber-500">
            <div class="flex justify-between items-start">
              <h2 class="text-lg font-bold text-gray-900">Outbound Connection Request</h2>
              <span class="text-xs font-mono bg-gray-100 px-2 py-1 rounded">PID {@prompt.pid}</span>
            </div>

            <div class="text-sm space-y-1.5 bg-gray-50 p-3 rounded font-mono">
              <div><span class="text-gray-500">Process:</span> {@prompt.process}</div>
              <div :if={@prompt.args != ""} class="text-xs text-gray-600 break-all">
                <span class="text-gray-500">Args:</span> {@prompt.args}
              </div>
              <div>
                <span class="text-gray-500">Target:</span> {@prompt.dst_host}:{@prompt.dst_port} ({@prompt.protocol})
              </div>
              <div>
                <span class="text-gray-500">IP / Owner:</span> {@prompt.dst_ip} — {@prompt.owner}
              </div>
            </div>

            <div class="grid grid-cols-2 gap-2 pt-2 text-sm">
              <button
                phx-click="decide"
                phx-value-action="allow"
                phx-value-duration="once"
                phx-value-target="process"
                class="bg-emerald-600 hover:bg-emerald-700 text-white font-medium py-2 px-3 rounded"
              >
                Allow Once (Process)
              </button>
              <button
                phx-click="decide"
                phx-value-action="deny"
                phx-value-duration="once"
                phx-value-target="process"
                class="bg-rose-600 hover:bg-rose-700 text-white font-medium py-2 px-3 rounded"
              >
                Deny Once (Process)
              </button>
              <button
                phx-click="decide"
                phx-value-action="allow"
                phx-value-duration="always"
                phx-value-target="process"
                class="bg-emerald-100 hover:bg-emerald-200 text-emerald-900 font-medium py-2 px-3 rounded"
              >
                Allow Always (Process)
              </button>
              <button
                phx-click="decide"
                phx-value-action="deny"
                phx-value-duration="always"
                phx-value-target="host"
                class="bg-rose-100 hover:bg-rose-200 text-rose-900 font-medium py-2 px-3 rounded"
              >
                Deny Always (Host)
              </button>
            </div>
          </div>
        </div>

        <div
          :if={@rdap_result || @rdap_error}
          class="bg-slate-900 text-slate-100 p-4 rounded-lg text-sm space-y-2"
        >
          <div class="flex justify-between items-center">
            <h3 class="font-semibold text-sky-400">
              RDAP Ownership Record {if @rdap_result, do: "(#{@rdap_result.ip})"}
            </h3>
            <button phx-click="close_whois" class="text-xs text-slate-400 hover:text-white">
              Close ✕
            </button>
          </div>
          <p :if={@rdap_error} class="text-rose-400">{@rdap_error}</p>
          <div :if={@rdap_result} class="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono text-xs">
            <div><span class="text-slate-400 block">Network Name</span>{@rdap_result.name}</div>
            <div><span class="text-slate-400 block">CIDR Block</span>{@rdap_result.cidr}</div>
            <div><span class="text-slate-400 block">Country</span>{@rdap_result.country}</div>
            <div><span class="text-slate-400 block">Handle</span>{@rdap_result.handle}</div>
            <div class="col-span-2 md:col-span-4">
              <span class="text-slate-400 block">Registered Entities &amp; Abuse Contacts</span>
              <ul class="list-disc list-inside mt-1 space-y-0.5">
                <li :for={ent <- @rdap_result.entities}>{ent}</li>
              </ul>
            </div>
          </div>
        </div>
        <div :if={@group_by_process} class="space-y-4">
          <div
            :for={group <- grouped_by_process(@visible_events)}
            class="bg-white shadow rounded-lg border overflow-hidden"
          >
            <div class="px-4 py-3 bg-gray-50 border-b flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-3">
                <span class="font-mono text-sm font-bold text-gray-900">{group.process}</span>
                <span class="text-xs bg-gray-200 text-gray-700 px-2 py-0.5 rounded-full">
                  {group.total_count} hits
                </span>
                <span class="text-xs text-emerald-700">{group.allowed_count} allowed</span>
                <span class="text-xs text-rose-700">{group.denied_count} denied</span>
              </div>
              <div class="flex items-center gap-2 text-xs">
                <button
                  phx-click="quick_rule"
                  phx-value-action="allow"
                  phx-value-target="process"
                  phx-value-process={group.process}
                  phx-value-host=""
                  phx-value-ip=""
                  class="bg-emerald-100 hover:bg-emerald-200 text-emerald-900 px-2.5 py-1 rounded font-medium"
                >
                  + Allow Process Always
                </button>
                <button
                  phx-click="quick_rule"
                  phx-value-action="deny"
                  phx-value-target="process"
                  phx-value-process={group.process}
                  phx-value-host=""
                  phx-value-ip=""
                  class="bg-rose-100 hover:bg-rose-200 text-rose-900 px-2.5 py-1 rounded font-medium"
                >
                  + Block Process Always
                </button>
              </div>
            </div>

            <table class="min-w-full divide-y divide-gray-100 text-xs">
              <tbody class="divide-y divide-gray-100">
                <tr :for={conn <- group.unique_destinations} class="hover:bg-gray-50">
                  <td class="px-4 py-2 font-medium text-gray-900">
                    {conn.dst_host}:{conn.dst_port}
                    <span class="font-mono text-gray-400 ml-1">({conn.dst_ip})</span>
                  </td>
                  <td class="px-4 py-2 text-gray-600">{conn.owner}</td>
                  <td class="px-4 py-2 text-right space-x-2">
                    <button
                      phx-click="whois"
                      phx-value-ip={conn.dst_ip}
                      class="text-indigo-600 hover:underline"
                    >
                      WHOIS
                    </button>
                    <button
                      phx-click="quick_rule"
                      phx-value-action="deny"
                      phx-value-target="host"
                      phx-value-process=""
                      phx-value-host={conn.dst_host}
                      phx-value-ip=""
                      class="text-rose-600 hover:underline"
                    >
                      Block Host
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div :if={!@group_by_process} class="bg-white shadow rounded-lg overflow-hidden border">
          <table class="min-w-full divide-y divide-gray-200 text-sm">
            <thead class="bg-gray-100 text-left text-xs font-semibold text-gray-600 uppercase">
              <tr>
                <th class="px-4 py-3">Process</th>
                <th class="px-4 py-3">Destination</th>
                <th class="px-4 py-3">Port / Proto</th>
                <th class="px-4 py-3">IP Owner (ASN)</th>
                <th class="px-4 py-3">Status</th>
                <th class="px-4 py-3 text-right">Quick Rules &amp; Lookup</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr :for={conn <- @visible_events} class="hover:bg-gray-50">
                <td class="px-4 py-2.5 font-mono text-xs">
                  <div class="font-semibold text-gray-900">{conn.process}</div>
                  <div class="text-gray-400">PID {conn.pid}</div>
                </td>
                <td class="px-4 py-2.5">
                  <div class="font-medium text-gray-900">{conn.dst_host}</div>
                  <div class="font-mono text-xs text-gray-500">{conn.dst_ip}</div>
                </td>
                <td class="px-4 py-2.5 font-mono text-xs text-gray-600">
                  {conn.dst_port} / {conn.protocol}
                </td>
                <td class="px-4 py-2.5 text-xs text-gray-700 font-medium">
                  {conn.owner}
                </td>
                <td class="px-4 py-2.5">
                  <span class={[
                    "px-2 py-0.5 rounded-full text-xs font-semibold uppercase",
                    if(conn.action == "allow",
                      do: "bg-emerald-100 text-emerald-800",
                      else: "bg-rose-100 text-rose-800"
                    )
                  ]}>
                    {conn.action}
                  </span>
                </td>
                <td class="px-4 py-2.5 text-right text-xs space-x-2">
                  <button
                    phx-click="whois"
                    phx-value-ip={conn.dst_ip}
                    class="text-indigo-600 hover:underline font-medium"
                  >
                    WHOIS
                  </button>
                  <button
                    phx-click="quick_rule"
                    phx-value-action="allow"
                    phx-value-target="process"
                    phx-value-process={conn.process}
                    phx-value-host=""
                    phx-value-ip=""
                    class="text-emerald-700 hover:underline"
                  >
                    +Allow App
                  </button>
                  <button
                    phx-click="quick_rule"
                    phx-value-action="deny"
                    phx-value-target="host"
                    phx-value-process=""
                    phx-value-host={conn.dst_host}
                    phx-value-ip=""
                    class="text-rose-700 hover:underline"
                  >
                    +Block Host
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="bg-white p-5 rounded-lg shadow-sm border space-y-4">
          <h2 class="text-base font-semibold text-gray-800">Create Custom Firewall Rule</h2>
          <form phx-submit="create_rule" class="grid grid-cols-1 md:grid-cols-6 gap-3 text-sm">
            <input
              type="text"
              name="rule[name]"
              placeholder="Rule Name"
              required
              class="rounded border-gray-300"
            />
            <select name="rule[action]" class="rounded border-gray-300">
              <option value="deny">Deny</option>
              <option value="allow">Allow</option>
              <option value="reject">Reject</option>
            </select>
            <select name="rule[operator_type]" class="rounded border-gray-300">
              <option value="simple">Exact Match (simple)</option>
              <option value="regexp">Regex (regexp)</option>
              <option value="network">CIDR Subnet (network)</option>
            </select>
            <select name="rule[operand]" class="rounded border-gray-300">
              <option value="dest.host">dest.host</option>
              <option value="dest.ip">dest.ip</option>
              <option value="dest.network">dest.network</option>
              <option value="dest.port">dest.port</option>
              <option value="process.path">process.path</option>
            </select>
            <input
              type="text"
              name="rule[data]"
              placeholder="e.g. ^.*\\.ads\\.com$ or 10.0.0.0/8"
              required
              class="rounded border-gray-300 font-mono"
            />
            <input type="hidden" name="rule[duration]" value="always" />
            <button
              type="submit"
              class="bg-indigo-600 hover:bg-indigo-700 text-white font-medium py-2 px-4 rounded"
            >
              Add Rule
            </button>
          </form>
        </div>

        <div class="bg-white shadow rounded-lg overflow-hidden border">
          <div class="px-4 py-3 bg-gray-100 border-b flex justify-between items-center">
            <h2 class="text-sm font-semibold text-gray-700">
              Persisted Firewall Rules ({length(@rules)})
            </h2>
            <span class="text-xs text-gray-500">
              Adapter: {inspect(Application.get_env(:opensnitch, :db_adapter))}
            </span>
          </div>
          <table class="min-w-full divide-y divide-gray-200 text-sm">
            <thead class="bg-gray-50 text-left text-xs font-semibold text-gray-500 uppercase">
              <tr>
                <th class="px-4 py-2">Rule Name</th>
                <th class="px-4 py-2">Match Criteria</th>
                <th class="px-4 py-2">Action</th>
                <th class="px-4 py-2">Status</th>
                <th class="px-4 py-2 text-right">Controls</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr :for={rule <- @rules}>
                <td class="px-4 py-2 font-medium">{rule.name}</td>
                <td class="px-4 py-2 font-mono text-xs text-gray-600">
                  {rule.operand} ({rule.operator_type}) "{rule.data}"
                </td>
                <td class="px-4 py-2 uppercase text-xs font-bold">{rule.action}</td>
                <td class="px-4 py-2 text-xs">
                  {if rule.enabled, do: "Active", else: "Disabled"}
                </td>
                <td class="px-4 py-2 text-right space-x-3 text-xs">
                  <button
                    phx-click="toggle_rule"
                    phx-value-id={rule.id}
                    class="text-indigo-600 hover:underline"
                  >
                    {if rule.enabled, do: "Disable", else: "Enable"}
                  </button>
                  <button
                    phx-click="delete_rule"
                    phx-value-id={rule.id}
                    class="text-rose-600 hover:underline"
                  >
                    Delete
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
    </Layouts.app>
    """
  end
end
