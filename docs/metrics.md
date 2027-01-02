# Metrics

With `metrics_listen_addr` set in the config, rustscale serves metrics for
[Prometheus](https://prometheus.io) at `/metrics` on that address:

```toml
metrics_listen_addr = "127.0.0.1:9090"
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: rustscale
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

The endpoint has no authentication, so it gets a listener of its own and
is never served on `listen_addr`, the port clients reach. Bind it to an
address only your Prometheus can reach. Without the key, no metrics are
served.

| Metric | Type | Labels | What it counts |
| --- | --- | --- | --- |
| `rustscale_nodes_connected` | gauge | | Nodes with a map stream open, which is what `nodes list` shows as online |
| `rustscale_registrations_total` | counter | `outcome` | Registration requests from clients that could be read (a malformed one is only an HTTP 400 on `/machine/register`): `authorized`, `login_required` (sent to a login page, or still waiting at one), `logged_out`, `denied` (also when too many logins are waiting), `error` |
| `rustscale_map_responses_sent_total` | counter | `kind` | Map responses sent: `full` (a node's whole map), `changes` (only what changed since the last one), `keepalive`, `node_gone` (the node was deleted), `ping` (a request for the node to call the server back) |
| `rustscale_map_builds_failed_total` | counter | | Times a node's map could not be built for its open map stream, because the store, the policy engine or a relay source failed. The stream stays open with the map the node has, and tries again after 1 second, then 2, up to every 30 |
| `rustscale_background_task_restarts_total` | counter | `task` | Times a piece of the work the server does on its own ended or panicked and was started again: `connected-nodes`, `router-probes`, `extra-records`, `client-versions`, `stun`. Anything but 0 is a bug worth reporting; `/health` names such a task while it waits to be started again, and stays 200 |
| `rustscale_http_requests_total` | counter | `method`, `path`, `code` | HTTP requests from clients, on the public listener and inside Noise sessions (`/machine/register`, `/machine/map`) |
| `rustscale_http_request_duration_seconds` | histogram | `method`, `path` | Time from a request to the start of its response. A map stream stays open long after that |
| `rustscale_store_operation_duration_seconds` | histogram | `operation` | Time each call on the store (the database) took, by the call: `create_node`, `list_nodes`, `commit` and so on. `begin` includes the wait for another transaction to end, so it grows when operations queue up. A call the server gave up on (`operation_timeout`) is counted with the time it was waited for |
| `rustscale_plugin_work_failures_total` | counter | `plugin`, `work` | Times the background work of a plugin failed or panicked and was started again. `plugin` is `derp-url` for the reading of `derp.urls`. A count that keeps growing means that work is not getting done |

`path` is the route that handled the request, or `unmatched` when none
did, and `method` is `other` for methods the server has no routes for:
label values never hold text a client chose. No metric names a node, a
user or a key.

The output is in the OpenMetrics text format, which Prometheus reads.
Metric names differ from Headscale's (`headscale_...`), so dashboards made
for Headscale need their queries changed.
