// The Users page: who is in the tailnet, and in which role.

import { useState } from "react";
import type { Role, SessionUser } from "./api";
import { Dialog } from "./dialog";
import { ROLES } from "./roles";
import { useLoaded, useServer } from "./server";
import { Time } from "./time";

export const USERS_PATH = "/api/v2/tailnet/-/users";

export interface User {
  id: string;
  displayName: string;
  loginName: string;
  role: Role;
  /** Not known of users from before the server kept it. */
  created?: string;
  deviceCount: number;
  currentlyConnected: boolean;
  /** Left out for a user who never was here. */
  lastSeen?: string;
}

export function Users({ user: me }: { user: SessionUser }) {
  const { may } = useServer();
  const { data, problem, reload } = useLoaded<{ users: User[] }>(USERS_PATH);
  const [search, setSearch] = useState("");
  const [changing, setChanging] = useState<User | null>(null);

  const sorted = [...(data?.users ?? [])].sort((a, b) => a.loginName.localeCompare(b.loginName));
  const wanted = search.trim().toLowerCase().split(/\s+/);
  const shown = sorted.filter((user) => {
    const text = `${user.loginName} ${user.displayName} ${ROLES[user.role].name}`.toLowerCase();
    return wanted.every((word) => text.includes(word));
  });
  // As the server decides: nobody changes their own role, and only an
  // Owner that of an Owner.
  const changeable = (user: User) =>
    may("write-users") &&
    user.id !== String(me.id) &&
    (user.role !== "owner" || me.role === "owner");

  return (
    <>
      <h1>Users</h1>
      {problem && (
        <p className="problem inset" role="alert">
          {problem.message}
        </p>
      )}
      {!data && !problem && <p className="quiet">Loading…</p>}
      {data && (
        <>
          <div className="bar">
            <input
              type="search"
              aria-label="Search users"
              placeholder="Search by name or role…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <span className="quiet" role="status">
              {shown.length === sorted.length
                ? `${sorted.length} ${sorted.length === 1 ? "user" : "users"}`
                : `${shown.length} of ${sorted.length} users`}
            </span>
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">User</th>
                  <th scope="col">Role</th>
                  <th scope="col">Machines</th>
                  <th scope="col">Joined</th>
                  <th scope="col">Last seen</th>
                  <th scope="col">
                    <span className="hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((user) => (
                  <tr key={user.id}>
                    <td>
                      <span className="name">{user.displayName}</span>
                      {user.id === String(me.id) && " (you)"}
                      <p className="quiet">{user.loginName}</p>
                    </td>
                    <td>{ROLES[user.role].name}</td>
                    <td>{user.deviceCount}</td>
                    <td>{user.created ? new Date(user.created).toLocaleDateString() : "Unknown"}</td>
                    <td>
                      {user.currentlyConnected ? (
                        <span className="state on">Connected</span>
                      ) : user.lastSeen ? (
                        <Time at={user.lastSeen} />
                      ) : (
                        "Never"
                      )}
                    </td>
                    <td>
                      {changeable(user) && (
                        <button type="button" onClick={() => setChanging(user)}>
                          Change role
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shown.length === 0 && <p>No user matches the search.</p>}
        </>
      )}
      {changing && (
        <ChangeRole
          user={changing}
          byOwner={me.role === "owner"}
          onDone={reload}
          onClose={() => setChanging(null)}
        />
      )}
    </>
  );
}

interface ChangeRoleProps {
  user: User;
  /** Only an Owner makes another. */
  byOwner: boolean;
  onDone: () => Promise<void>;
  onClose: () => void;
}

function ChangeRole({ user, byOwner, onDone, onClose }: ChangeRoleProps) {
  const { post } = useServer();
  const [role, setRole] = useState(user.role);
  const roles = (Object.keys(ROLES) as Role[]).filter((each) => byOwner || each !== "owner");
  return (
    <Dialog
      title={`Role of ${user.loginName}`}
      action="Change role"
      onConfirm={async () => {
        await post(`/api/v2/users/${user.id}/role`, { role });
        await onDone();
      }}
      onClose={onClose}
    >
      <fieldset>
        <legend className="hidden">Role</legend>
        {roles.map((each) => (
          <label key={each} className="check choice">
            <input
              type="radio"
              name="role"
              checked={role === each}
              onChange={() => setRole(each)}
            />
            <span>
              {ROLES[each].name}
              <span className="quiet block">{ROLES[each].may}</span>
            </span>
          </label>
        ))}
      </fieldset>
    </Dialog>
  );
}
