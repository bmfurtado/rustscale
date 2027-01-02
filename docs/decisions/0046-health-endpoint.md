# 0046: What `/health` answers

Status: accepted by the maintainer (2027-01-02).

## Context

`GET /health` always answered `ok` (#295). It is what a reverse proxy, a
container orchestrator and the packages' own checks ask, so its status
code decides whether the server gets traffic and whether it is
restarted.

The server now knows two things it did not: whether its store answers,
and whether a piece of its recurring work (`connected-nodes`,
`router-probes`, `extra-records`, `client-versions`, `stun`) has ended and waits to be started again.

Tailscale's own service has nothing to compare with. Headscale's
`/health` fails only when its database does not answer a ping.

## Decision

1. **The store decides the status.** 503 while a small read fails or
   takes more than 5 seconds, 200 otherwise. Without the store no client
   can register, log in or get a map, so sending them elsewhere or
   restarting is right. Five seconds, so that a large write which holds
   SQLite for a moment does not take the server out.
2. **Recurring work is named, not counted against the server.** A task
   that waits to be started again gets a line after `ok`, still with
   200. Clients stay connected without any of these tasks, and the
   server starts them again itself. A proxy or a liveness probe that
   acted on a 503 would disconnect every client, or restart the server,
   over the client version check.
3. **A healthy server answers exactly `ok`,** which is what the packages
   compare with.
4. **What to alert on is the metric,**
   `rustscale_background_task_restarts_total`, not the endpoint.

## What was not chosen

- **503 for any task that is not running**, as #295 first said. It
  turns a small fault into an outage where there is one server, which
  is every installation.
- **Two endpoints**, `/health` for "the process runs" and `/ready` for
  the rest. Orchestrators know the split, but with one server per
  database there is nowhere else to send clients, and people would have
  to choose between two addresses to get what one gives.

## What follows

- A task that keeps ending shows only to somebody who reads the body,
  the log or the metrics.
- The work a plugin runs beside the server (note 0045) is reported
  the same way: named after `ok` while it waits to be run again, and
  counted in `rustscale_plugin_work_failures_total`.
