// The page of one machine: what is known of it, and what an
// administrator can do with it.

import { type ReactNode, useState } from "react";
import {
  type Device,
  type RouteChoice,
  keyExpired,
  label,
  routeChoices,
  shortName,
} from "./device";
import { Dialog } from "./dialog";
import { Badges, Connection } from "./machines";
import { Link, navigate } from "./router";
import { useLoaded, useServer } from "./server";
import { parseTags } from "./tags";
import { Time } from "./time";
import { ZoneField, useZones } from "./zones";

type Asking =
  | "rename"
  | "tags"
  | "zone"
  | "routes"
  | "approve"
  | "revoke"
  | "key-expiry"
  | "expire"
  | "update"
  | "remove";

export function MachinePage({ id }: { id: string }) {
  const { data: device, problem, reload } = useLoaded<Device>(`/api/v2/device/${id}?fields=all`);
  // It may have been removed while the page was open.
  if (problem?.status === 404) {
    return (
      <>
        <h1>Machine not found</h1>
        <p>
          It may have been removed. <Link to="/machines">Back to the machines</Link>
        </p>
      </>
    );
  }
  return (
    <>
      <p>
        <Link to="/machines">Machines</Link>
      </p>
      {problem && (
        <p className="problem inset" role="alert">
          {problem.message}
        </p>
      )}
      {!device && !problem && <p className="quiet">Loading…</p>}
      {device && <Machine device={device} reload={reload} />}
    </>
  );
}

interface MachineProps {
  device: Device;
  reload: () => Promise<void>;
}

function Machine({ device, reload }: MachineProps) {
  const { may } = useServer();
  const [asking, setAsking] = useState<Asking | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const manages = may("write-devices");
  const zones = useZones();
  const places = may("place-devices") && zones.length > 0;
  const routes = routeChoices(device);

  const ask = (what: Asking, text: string, danger = false) => (
    <button
      type="button"
      className={danger ? "danger" : undefined}
      onClick={() => {
        setNotice(null);
        setAsking(what);
      }}
    >
      {text}
    </button>
  );

  return (
    <>
      <h1>
        {shortName(device)} <Connection device={device} />
      </h1>
      <p className="badges">
        <Badges device={device} />
      </p>
      {!device.authorized && (
        <p className="callout">
          This machine has joined and waits for approval. Until then it reaches nothing in the tailnet.{" "}
          {manages && ask("approve", "Approve")}
        </p>
      )}
      {notice && (
        <p className="callout notice" role="status">
          {notice}
        </p>
      )}

      <section>
        <h2>Details</h2>
        <dl className="facts">
          <Fact name="Full name">{device.name}</Fact>
          {(device.zone || zones.length > 0) && <Fact name="DNS zone">{device.zone ?? "None"}</Fact>}
          <Fact name="Host name">{device.hostname}</Fact>
          <Fact name="User">{device.tags?.length ? "None: the machine is tagged" : device.user}</Fact>
          <Fact name="Tags">{device.tags?.join(", ") || "None"}</Fact>
          <Fact name="Addresses">
            {device.addresses.map((address) => (
              <div key={address}>{address}</div>
            ))}
          </Fact>
          <Fact name="Operating system">{device.os || "Unknown"}</Fact>
          <Fact name="Tailscale version">{device.clientVersion || "Unknown"}</Fact>
          <Fact name="Key expiry">
            {device.keyExpiryDisabled ? "Disabled" : <Time at={device.expires} />}
            {keyExpired(device) && " (expired: someone has to log in on the machine again)"}
          </Fact>
          <Fact name="Last seen">
            {device.connectedToControl ? "Now" : device.lastSeen ? <Time at={device.lastSeen} /> : "Never"}
          </Fact>
          <Fact name="Added">
            <Time at={device.created} />
          </Fact>
          <Fact name="Incoming connections">
            {device.blocksIncomingConnections ? "Blocked by the machine" : "As the policy allows"}
          </Fact>
        </dl>
        {(manages || places) && (
          <div className="buttons start">
            {manages && ask("rename", "Rename")}
            {manages && ask("tags", "Edit tags")}
            {places && ask("zone", "Change DNS zone")}
            {manages &&
              ask("key-expiry", device.keyExpiryDisabled ? "Enable key expiry" : "Disable key expiry")}
            {manages && device.connectedToControl && ask("update", "Update client")}
          </div>
        )}
      </section>

      <section>
        <h2>Routes</h2>
        {routes.length === 0 ? (
          <p className="quiet">
            None. A machine offers routes with <code>tailscale set --advertise-routes</code> or{" "}
            <code>--advertise-exit-node</code>.
          </p>
        ) : (
          <ul className="routes">
            {routes.map((route) => (
              <li key={route.label}>
                <code>{route.label}</code>{" "}
                <span className={route.enabled ? "badge" : "badge attention"}>
                  {route.enabled ? "Enabled" : "Not enabled"}
                </span>
                {!route.advertised && <span className="badge">Not offered by the machine</span>}
              </li>
            ))}
          </ul>
        )}
        {routes.length > 0 && may("write-routes") && (
          <div className="buttons start">{ask("routes", "Edit routes")}</div>
        )}
      </section>

      {manages && (
        <section>
          <h2>Access</h2>
          <div className="buttons start">
            {device.authorized && ask("revoke", "Withdraw approval")}
            {!keyExpired(device) && ask("expire", "Expire key now", true)}
            {ask("remove", "Remove machine", true)}
          </div>
        </section>
      )}

      {asking && (
        <Ask
          what={asking}
          device={device}
          zones={zones}
          onDone={async (text) => {
            await reload();
            setNotice(text);
          }}
          onClose={() => setAsking(null)}
        />
      )}
    </>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </>
  );
}

interface AskProps {
  what: Asking;
  device: Device;
  zones: string[];
  /** Shows the machine as it is now, and says what was done. */
  onDone: (notice: string) => Promise<void>;
  onClose: () => void;
}

function Ask({ what, device, zones, onDone, onClose }: AskProps) {
  const { post, remove } = useServer();
  const path = `/api/v2/device/${device.id}`;
  const name = shortName(device);
  const doing = (request: () => Promise<unknown>, notice: string) => async () => {
    await request();
    await onDone(notice);
  };

  switch (what) {
    case "rename":
      return <Rename device={device} path={path} onDone={onDone} onClose={onClose} />;
    case "tags":
      return <EditTags device={device} path={path} onDone={onDone} onClose={onClose} />;
    case "zone":
      return <Place zones={zones} device={device} path={path} onDone={onDone} onClose={onClose} />;
    case "routes":
      return <EditRoutes device={device} path={path} onDone={onDone} onClose={onClose} />;
    case "approve":
      return (
        <Dialog
          title={`Approve ${name}?`}
          action="Approve"
          onConfirm={doing(() => post(`${path}/authorized`, { authorized: true }), "Approved.")}
          onClose={onClose}
        >
          <p>It can reach what the policy allows as soon as it is approved.</p>
        </Dialog>
      );
    case "revoke":
      return (
        <Dialog
          title={`Withdraw the approval of ${name}?`}
          action="Withdraw approval"
          danger
          onConfirm={doing(
            () => post(`${path}/authorized`, { authorized: false }),
            "Approval withdrawn.",
          )}
          onClose={onClose}
        >
          <p>It stays in the tailnet and reaches nothing there until it is approved again.</p>
        </Dialog>
      );
    case "key-expiry": {
      const disable = !device.keyExpiryDisabled;
      return (
        <Dialog
          title={disable ? `Disable key expiry for ${name}?` : `Enable key expiry for ${name}?`}
          action={disable ? "Disable key expiry" : "Enable key expiry"}
          onConfirm={doing(
            () => post(`${path}/key`, { keyExpiryDisabled: disable }),
            disable ? "Key expiry disabled." : "Key expiry follows its schedule again.",
          )}
          onClose={onClose}
        >
          <p>
            {disable
              ? "The machine stays logged in for good. This suits servers nobody logs in on; on other machines a key that expires limits what a lost one can do."
              : "The key expires when it was to before expiry was disabled. If that time has passed, the machine is cut off until someone logs in on it again. A key that never had such a time gets the usual lifetime from now."}
          </p>
        </Dialog>
      );
    }
    case "expire":
      return (
        <Dialog
          title={`Expire the key of ${name} now?`}
          action="Expire key"
          danger
          onConfirm={doing(() => post(`${path}/expire`), "The key has expired.")}
          onClose={onClose}
        >
          <p>The machine is cut off at once, until someone logs in on it again.</p>
        </Dialog>
      );
    case "update":
      return (
        <Dialog
          title={`Update Tailscale on ${name}?`}
          action="Update client"
          onConfirm={doing(
            () => post(`/admin/api/devices/${device.id}/update`),
            "The update has started. The machine reports its new version when it is done.",
          )}
          onClose={onClose}
        >
          <p>
            The machine is asked to install the newest Tailscale client. Its connections drop for a
            moment. It must allow this, with <code>tailscale set --auto-update</code>.
          </p>
        </Dialog>
      );
    case "remove":
      return (
        <Dialog
          title={`Remove ${name}?`}
          action="Remove machine"
          danger
          onConfirm={async () => {
            await remove(path);
            navigate("/machines");
          }}
          onClose={onClose}
        >
          <p>
            It leaves the tailnet at once and loses its addresses. To bring it back, someone has to log
            in on it again.
          </p>
        </Dialog>
      );
  }
}

interface EditProps {
  device: Device;
  path: string;
  onDone: (notice: string) => Promise<void>;
  onClose: () => void;
}

function Rename({ device, path, onDone, onClose }: EditProps) {
  const { post } = useServer();
  const [name, setName] = useState(label(device));
  return (
    <Dialog
      title={`Rename ${shortName(device)}`}
      action="Save name"
      onConfirm={async () => {
        await post(`${path}/name`, { name: name.trim() });
        await onDone("Name saved.");
      }}
      onClose={onClose}
    >
      <label>
        Name
        <input type="text" value={name} onChange={(event) => setName(event.target.value)} />
      </label>
      <p className="quiet">
        Others reach the machine by this name. Leave it empty to follow the machine's own host name,{" "}
        {device.hostname}.
      </p>
    </Dialog>
  );
}

function Place({ zones, device, path, onDone, onClose }: EditProps & { zones: string[] }) {
  const { post } = useServer();
  const [zone, setZone] = useState(device.zone ?? null);
  return (
    <Dialog
      title={`Change the DNS zone of ${shortName(device)}`}
      action="Save zone"
      onConfirm={async () => {
        await post(`${path}/zone`, { zone });
        await onDone("DNS zone saved.");
      }}
      onClose={onClose}
    >
      <ZoneField zones={zones} value={zone} none="None" onChange={setZone} />
      <p className="quiet">
        The machine's full name changes with its zone. What reaches it by the old name stops working.
      </p>
    </Dialog>
  );
}

function EditTags({ device, path, onDone, onClose }: EditProps) {
  const { post } = useServer();
  const [text, setText] = useState(device.tags?.join(" ") ?? "");
  return (
    <Dialog
      title={`Edit the tags of ${shortName(device)}`}
      action="Save tags"
      onConfirm={async () => {
        await post(`${path}/tags`, { tags: parseTags(text) });
        await onDone("Tags saved.");
      }}
      onClose={onClose}
    >
      <label>
        Tags, separated by spaces
        <input
          type="text"
          value={text}
          placeholder="tag:server tag:prod"
          onChange={(event) => setText(event.target.value)}
        />
      </label>
      <p className="quiet">
        A tagged machine belongs to its tags and no longer to a user. Tags must be defined under
        tagOwners in the policy file, and the last tag cannot be removed.
      </p>
    </Dialog>
  );
}

function EditRoutes({ device, path, onDone, onClose }: EditProps) {
  const { post } = useServer();
  // As they were when the dialog opened, so that a refresh of the page
  // underneath changes nothing that is being chosen here.
  const [routes, setRoutes] = useState<RouteChoice[]>(() => routeChoices(device));
  const toggle = (label: string) =>
    setRoutes((now) =>
      now.map((route) => (route.label === label ? { ...route, enabled: !route.enabled } : route)),
    );
  return (
    <Dialog
      title={`Edit the routes of ${shortName(device)}`}
      action="Save routes"
      onConfirm={async () => {
        const enabled = routes.filter((route) => route.enabled);
        await post(`${path}/routes`, { routes: enabled.flatMap((route) => route.prefixes) });
        await onDone("Routes saved.");
      }}
      onClose={onClose}
    >
      {routes.map((route) => (
        <label key={route.label} className="check">
          <input type="checkbox" checked={route.enabled} onChange={() => toggle(route.label)} />
          {route.label}
          {!route.advertised && <span className="quiet"> (not offered by the machine now)</span>}
        </label>
      ))}
      <p className="quiet">Other machines use an enabled route if the policy lets them.</p>
    </Dialog>
  );
}
