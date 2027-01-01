// The Keys page: auth keys, with which machines join, and access tokens,
// with which a person's programs call the API.

import { type ReactNode, useState } from "react";
import type { SessionUser } from "./api";
import { Dialog } from "./dialog";
import { useLoaded, useServer } from "./server";
import { parseTags } from "./tags";
import { USERS_PATH, type User } from "./users";
import { ZoneField, useZones } from "./zones";

const PATH = "/api/v2/tailnet/-/keys";
const DAY = 24 * 60 * 60;
const MAX_DAYS = 90;

interface Key {
  id: string;
  keyType: "auth" | "api";
  description: string;
  created: string;
  expires?: string;
  /** It expired, was revoked, or was for one machine and has joined it. */
  invalid: boolean;
  userId?: string;
  capabilities?: {
    devices: {
      create: {
        reusable: boolean;
        ephemeral: boolean;
        preauthorized: boolean;
        tags: string[];
        zone?: string;
      };
    };
  };
}

/** A key just made, which the server shows this once. */
interface Made {
  what: string;
  key: string;
}

export function Keys({ user }: { user: SessionUser }) {
  const { may, remove } = useServer();
  const [everyone, setEveryone] = useState(false);
  const { data, problem, reload } = useLoaded<{ keys: Key[] }>(`${PATH}?all=${everyone}&invalid=true`);
  // Keys name their users by number only.
  const users = useLoaded<{ users: User[] }>(USERS_PATH).data?.users ?? [];
  const [asking, setAsking] = useState<"auth" | "api" | null>(null);
  const [revoking, setRevoking] = useState<Key | null>(null);
  const [made, setMade] = useState<Made | null>(null);

  const newest = [...(data?.keys ?? [])].sort((a, b) => b.created.localeCompare(a.created));
  const table = (type: Key["keyType"], none: string) => (
    <KeyTable
      keys={newest.filter((key) => key.keyType === type)}
      loading={!data && !problem}
      none={none}
      user={user}
      users={users}
      onRevoke={may(type === "auth" ? "write-keys" : "write-tokens") ? setRevoking : null}
    />
  );
  const done = async (now: Made) => {
    setMade(now);
    await reload();
  };

  return (
    <>
      <h1>Keys</h1>
      {problem && (
        <p className="problem inset" role="alert">
          {problem.message}
        </p>
      )}
      {made && <NewKey made={made} onClose={() => setMade(null)} />}
      <label className="check">
        <input type="checkbox" checked={everyone} onChange={() => setEveryone(!everyone)} />
        Show everyone's keys, not only yours
      </label>

      <section>
        <h2>Auth keys</h2>
        <p className="quiet">
          A machine joins with one instead of a login:{" "}
          <code>tailscale up --login-server {window.location.origin} --auth-key KEY</code>
        </p>
        {may("write-keys") && (
          <div className="buttons start">
            <button type="button" onClick={() => setAsking("auth")}>
              Create auth key
            </button>
          </div>
        )}
        {table("auth", "No auth keys.")}
      </section>

      <section>
        <h2>API access tokens</h2>
        <p className="quiet">
          A program with one may do everything its owner may, for as long as they may.
        </p>
        {may("write-tokens") && (
          <div className="buttons start">
            <button type="button" onClick={() => setAsking("api")}>
              Create access token
            </button>
          </div>
        )}
        {table("api", "No access tokens.")}
      </section>

      {asking === "auth" && <CreateAuthKey onDone={done} onClose={() => setAsking(null)} />}
      {asking === "api" && <CreateToken onDone={done} onClose={() => setAsking(null)} />}
      {revoking && (
        <Dialog
          title={`Revoke ${revoking.description || revoking.id}?`}
          action="Revoke"
          danger
          onConfirm={async () => {
            await remove(`${PATH}/${revoking.id}`);
            await reload();
          }}
          onClose={() => setRevoking(null)}
        >
          <p>
            {revoking.keyType === "auth"
              ? "No more machines join with it. Those that did stay."
              : "Programs that use it are refused from now on."}
          </p>
        </Dialog>
      )}
    </>
  );
}

function NewKey({ made, onClose }: { made: Made; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="callout" role="status">
      <p className="first">
        {made.what} Copy it now: it is not shown again.
      </p>
      <p>
        <code className="secret">{made.key}</code>
      </p>
      <div className="buttons start">
        {/* Browsers offer the clipboard to pages served over HTTPS only. */}
        {window.isSecureContext && (
          <button
            type="button"
            onClick={() => {
              navigator.clipboard.writeText(made.key).then(
                () => setCopied(true),
                () => setCopied(false),
              );
            }}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        )}
        <button type="button" onClick={onClose}>
          Done
        </button>
      </div>
    </div>
  );
}

interface KeyTableProps {
  keys: Key[];
  loading: boolean;
  none: string;
  user: SessionUser;
  users: User[];
  onRevoke: ((key: Key) => void) | null;
}

function KeyTable({ keys, loading, none, user, users, onRevoke }: KeyTableProps) {
  if (keys.length === 0) {
    return <p>{loading ? "Loading…" : none}</p>;
  }
  const day = (at: string) => new Date(at).toLocaleDateString();
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">User</th>
            <th scope="col">Created</th>
            <th scope="col">Expires</th>
            <th scope="col">
              <span className="hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => (
            <tr key={key.id}>
              <td>
                <span className="name">{key.description || "No description"}</span>
                <p className="quiet">{key.id}</p>
                <KeyBadges item={key} />
              </td>
              <td>{owner(key, user, users)}</td>
              <td>{day(key.created)}</td>
              <td>{key.expires ? day(key.expires) : "Never"}</td>
              <td>
                {onRevoke && !key.invalid && (
                  <button type="button" className="danger" onClick={() => onRevoke(key)}>
                    Revoke
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function owner(key: Key, user: SessionUser, users: User[]): string {
  if (key.userId === undefined) {
    return "None";
  }
  if (key.userId === String(user.id)) {
    return "You";
  }
  return users.find(({ id }) => id === key.userId)?.loginName ?? `User ${key.userId}`;
}

function KeyBadges({ item }: { item: Key }) {
  const create = item.capabilities?.devices.create;
  const badges = [
    create?.reusable && "Reusable",
    create?.ephemeral && "Ephemeral",
    create?.preauthorized && "Pre-approved",
    ...(create?.tags ?? []),
    create?.zone && `DNS zone ${create.zone}`,
  ].filter((text) => typeof text === "string");
  return (
    <>
      {item.invalid && <span className="badge attention">No longer valid</span>}
      {badges.map((text) => (
        <span key={text} className="badge">
          {text}
        </span>
      ))}
    </>
  );
}

interface CreateProps {
  onDone: (made: Made) => Promise<void>;
  onClose: () => void;
}

function CreateAuthKey({ onDone, onClose }: CreateProps) {
  const { may, post } = useServer();
  const zones = useZones();
  const [zone, setZone] = useState<string | null>(null);
  const [description, setDescription] = useState("");
  const [days, setDays] = useState("90");
  const [tags, setTags] = useState("");
  const [reusable, setReusable] = useState(false);
  const [ephemeral, setEphemeral] = useState(false);
  const [preauthorized, setPreauthorized] = useState(false);
  return (
    <Dialog
      title="Create an auth key"
      action="Create key"
      onConfirm={async () => {
        const create = { reusable, ephemeral, preauthorized, tags: parseTags(tags), zone };
        const answer = (await post(PATH, {
          description,
          expirySeconds: Number(days) * DAY,
          capabilities: { devices: { create } },
        })) as { key: string };
        await onDone({ what: "The auth key is ready.", key: answer.key });
      }}
      onClose={onClose}
    >
      <Text label="Description" value={description} onChange={setDescription} />
      <Days value={days} onChange={setDays} />
      <Text
        label="Tags, separated by spaces"
        value={tags}
        placeholder="tag:server"
        onChange={setTags}
      />
      {may("place-devices") && zones.length > 0 && (
        <ZoneField zones={zones} value={zone} none="Not set by the key" onChange={setZone} />
      )}
      <Check checked={reusable} onChange={setReusable}>
        Reusable: more than one machine can join with it
      </Check>
      <Check checked={ephemeral} onChange={setEphemeral}>
        Ephemeral: its machines are removed once they go offline
      </Check>
      <Check checked={preauthorized} onChange={setPreauthorized}>
        Pre-approved: its machines do not wait for approval
      </Check>
      <p className="quiet">Without tags, the machines belong to you.</p>
    </Dialog>
  );
}

function CreateToken({ onDone, onClose }: CreateProps) {
  const { post } = useServer();
  const [description, setDescription] = useState("");
  const [days, setDays] = useState("30");
  return (
    <Dialog
      title="Create an API access token"
      action="Create token"
      onConfirm={async () => {
        const answer = (await post("/admin/api/tokens", { description, days: Number(days) })) as {
          key: string;
        };
        await onDone({ what: "The access token is ready.", key: answer.key });
      }}
      onClose={onClose}
    >
      <Text label="Description" value={description} onChange={setDescription} />
      <Days value={days} onChange={setDays} />
      <p className="quiet">Whoever holds the token can do what you can. Keep it like a password.</p>
    </Dialog>
  );
}

interface TextProps {
  label: string;
  value: string;
  placeholder?: string;
  onChange: (text: string) => void;
}

function Text({ label, value, placeholder, onChange }: TextProps) {
  return (
    <label className="field">
      {label}
      <input
        type="text"
        value={value}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

function Days({ value, onChange }: { value: string; onChange: (text: string) => void }) {
  return (
    <label className="field">
      Expires after, in days
      <input
        type="number"
        required
        min={1}
        max={MAX_DAYS}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

interface CheckProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  children: ReactNode;
}

function Check({ checked, onChange, children }: CheckProps) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} onChange={() => onChange(!checked)} />
      <span>{children}</span>
    </label>
  );
}
