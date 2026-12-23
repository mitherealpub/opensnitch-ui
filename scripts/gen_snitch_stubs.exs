File.mkdir_p!("lib/opensnitch/snitch/proto")

code = """
defmodule Protocol.Operator do
  defstruct type: "simple", operand: "", data: "", sensitive: false
end

defmodule Protocol.Rule do
  defstruct name: "",
            enabled: true,
            precedence: false,
            action: "deny",
            duration: "once",
            operator: %Protocol.Operator{}
end

defmodule Protocol.Connection do
  defstruct protocol: "",
            src_ip: "",
            src_port: 0,
            dst_ip: "",
            dst_host: "",
            dst_port: 0,
            user_id: 0,
            process_id: 0,
            process_path: "",
            process_cwd: "",
            process_args: [],
            process_env: %{}
end

defmodule Protocol.Event do
  defstruct time: "",
            connection: %Protocol.Connection{},
            rule: %Protocol.Rule{},
            unixnano: 0
end

defmodule Protocol.Statistics do
  defstruct daemon_version: "",
            rules: 0,
            uptime: 0,
            dns_responses: 0,
            connections: 0,
            ignored: 0,
            accepted: 0,
            dropped: 0,
            rule_hits: 0,
            rule_misses: 0,
            events: []
end

defmodule Protocol.PingRequest do
  defstruct id: 0, stats: %Protocol.Statistics{}
end

defmodule Protocol.PingReply do
  defstruct id: 0
end

defmodule Protocol.ClientConfig do
  defstruct id: 0, name: "", version: "", is_firewall_running: true, config: "", log_level: 0
end

defmodule Protocol.Notification do
  defstruct id: 0, client_name: "", server_name: "", type: :CHANGE_RULE, data: "", rules: []
end

defmodule Protocol.NotificationReply do
  defstruct id: 0, code: :OK, data: ""
end

defmodule Protocol.Alert do
  defstruct id: 0, type: :WARNING, action: :NONE, priority: :LOW, what: :GENERIC, data: ""
end

defmodule Protocol.MsgResponse do
  defstruct id: 0
end

defmodule Protocol.UI.Service do
  use GRPC.Service, name: "protocol.UI", protoc_gen_elixir_version: "0.13.0"

  rpc :Ping, Protocol.PingRequest, Protocol.PingReply
  rpc :AskRule, Protocol.Connection, Protocol.Rule
  rpc :Subscribe, Protocol.ClientConfig, Protocol.ClientConfig
  rpc :Notifications, stream(Protocol.NotificationReply), stream(Protocol.Notification)
  rpc :PostAlert, Protocol.Alert, Protocol.MsgResponse
end

defmodule Protocol.UI.Stub do
  use GRPC.Stub, service: Protocol.UI.Service
end
"""

File.write!("lib/opensnitch/snitch/proto/ui_stubs.ex", code)
IO.puts("Generated lib/opensnitch/snitch/proto/ui_stubs.ex successfully.")
