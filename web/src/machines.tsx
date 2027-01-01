// The Machines page: every device of the tailnet.

import { useMemo, useState } from "react";
import { type Device, badges, matches, owner, shortName, shortVersion } from "./device";
import { Link } from "./router";
import { useLoaded } from "./server";
import { Time } from "./time";

export function Badges({ device }: { device: Device }) {
  return badges(device).map(({ text, attention }) => (
    <span key={text} className={attention ? "badge attention" : "badge"}>
      {text}
    </span>
  ));
}

export function Connection({ device }: { device: Device }) {
  return (
    <span className={device.connectedToControl ? "state on" : "state"}>
      {device.connectedToControl ? "Connected" : "Offline"}
    </span>
  );
}

/** When a machine that is not connected last was. */
export function LastSeen({ device }: { device: Device }) {
  if (device.connectedToControl) {
    return null;
  }
  return (
    <span className="quiet">
      {device.lastSeen ? (
        <>
          Last seen <Time at={device.lastSeen} />
        </>
      ) : (
        "Never connected"
      )}
    </span>
  );
}

export function Machines() {
  const { data, problem } = useLoaded<{ devices: Device[] }>(
    "/api/v2/tailnet/-/devices?fields=all",
  );
  const [search, setSearch] = useState("");
  const sorted = useMemo(
    () => [...(data?.devices ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [data],
  );
  const shown = sorted.filter((device) => matches(device, search.trim()));

  return (
    <>
      <h1>Machines</h1>
      {problem && (
        <p className="problem inset" role="alert">
          {problem.message}
        </p>
      )}
      {!data && !problem && <p className="quiet">Loading…</p>}
      {data && sorted.length === 0 && (
        <p>
          No machine has joined yet. Run <code>tailscale up --login-server {window.location.origin}</code>{" "}
          on one to add it.
        </p>
      )}
      {sorted.length > 0 && (
        <>
          <div className="bar">
            <input
              type="search"
              aria-label="Search machines"
              placeholder="Search by name, user, tag, address, version…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <span className="quiet" role="status">
              {shown.length === sorted.length
                ? `${sorted.length} ${sorted.length === 1 ? "machine" : "machines"}`
                : `${shown.length} of ${sorted.length} machines`}
            </span>
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Machine</th>
                  <th scope="col">Addresses</th>
                  <th scope="col">Version</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((device) => (
                  <tr key={device.id}>
                    <td>
                      <Link to={`/machines/${device.id}`} className="name">
                        {shortName(device)}
                      </Link>
                      <p className="quiet">{owner(device)}</p>
                      <Badges device={device} />
                    </td>
                    <td>
                      {device.addresses.map((address) => (
                        <div key={address} className="address">
                          {address}
                        </div>
                      ))}
                    </td>
                    <td>
                      {shortVersion(device) || "Unknown"}
                      <p className="quiet">{device.os}</p>
                    </td>
                    <td>
                      <Connection device={device} />
                      <div>
                        <LastSeen device={device} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown.length === 0 && <p>No machine matches the search.</p>}
        </>
      )}
    </>
  );
}
