import { useCallback, useEffect, useState } from "react";
import { type Session, describe, fetchSession, signOut } from "./api";
import { Dns } from "./dns";
import { Keys } from "./keys";
import { MachinePage } from "./machine";
import { Machines } from "./machines";
import { Policy, type PolicyDraft, isEdited } from "./policy";
import { ROLES } from "./roles";
import { Link, usePath } from "./router";
import { ServerProvider } from "./server";
import { Settings } from "./settings";
import { Users } from "./users";

type State =
  | { at: "loading" }
  | { at: "signed-out" }
  | { at: "failed"; why: string }
  | { at: "signed-in"; session: Session };

export function App() {
  const [state, setState] = useState<State>({ at: "loading" });

  const load = useCallback(() => {
    setState({ at: "loading" });
    fetchSession().then(
      (session) => setState(session ? { at: "signed-in", session } : { at: "signed-out" }),
      (error: unknown) => setState({ at: "failed", why: describe(error) }),
    );
  }, []);
  useEffect(load, [load]);

  switch (state.at) {
    case "loading":
      return (
        <main className="center" aria-busy="true">
          <p className="quiet">Loading…</p>
        </main>
      );
    case "signed-out":
      return <SignIn />;
    case "failed":
      return (
        <main className="center">
          <section className="card" role="alert">
            <h1>The console could not load</h1>
            <p>{state.why}</p>
            <button type="button" onClick={load}>
              Try again
            </button>
          </section>
        </main>
      );
    case "signed-in":
      return <Console session={state.session} onSignedOut={() => setState({ at: "signed-out" })} />;
  }
}

function SignIn() {
  return (
    <main className="center">
      <section className="card">
        <p className="brand">rustscale</p>
        <h1>Admin console</h1>
        <p>Sign in to manage this tailnet. The console is for administrators: members have no access.</p>
        {/* A full page load: the server sends the browser to the identity provider. */}
        <a className="button primary" href="/admin/login">
          Sign in
        </a>
      </section>
      {/* Tailscale clients send people here whose device waits for approval. */}
      <section className="card">
        <h2>Is your device waiting for approval?</h2>
        <p>
          If Tailscale showed you this address, your device has joined and waits for an administrator
          to approve it. They do so on the Machines page of this console, or on the server:
        </p>
        <p>
          <code>rustscale nodes list --approved false</code>
          <br />
          <code>rustscale nodes approve --identifier ID</code>
        </p>
        <p>The device starts working as soon as it is approved. You do not have to log in on it again.</p>
      </section>
    </main>
  );
}

interface ConsoleProps {
  session: Session;
  onSignedOut: () => void;
}

function Console({ session, onSignedOut }: ConsoleProps) {
  const path = usePath();
  const [problem, setProblem] = useState<string | null>(null);
  const leave = useCallback(() => {
    signOut(session).then(onSignedOut, (error: unknown) => setProblem(describe(error)));
  }, [session, onSignedOut]);
  const { user } = session;

  return (
    <div className="shell">
      <header className="top">
        <Link to="/" className="brand">
          rustscale
        </Link>
        <nav aria-label="Pages">
          <Link to="/" current={path === "/"}>
            Overview
          </Link>
          <Link to="/machines" current={path.startsWith("/machines")}>
            Machines
          </Link>
          <Link to="/users" current={path === "/users"}>
            Users
          </Link>
          <Link to="/policy" current={path === "/policy"}>
            Access policy
          </Link>
          <Link to="/dns" current={path === "/dns"}>
            DNS
          </Link>
          <Link to="/keys" current={path === "/keys"}>
            Keys
          </Link>
          <Link to="/settings" current={path === "/settings"}>
            Settings
          </Link>
        </nav>
        <div className="who">
          <span className="account" title={user.login}>
            {user.display_name ?? user.login}
          </span>
          <span className="role">{ROLES[user.role].name}</span>
          <button type="button" onClick={leave}>
            Sign out
          </button>
        </div>
      </header>
      {problem && (
        <p className="problem" role="alert">
          {problem}
        </p>
      )}
      <main className="page">
        <ServerProvider session={session} onSignedOut={onSignedOut}>
          <Page path={path} session={session} />
        </ServerProvider>
      </main>
    </div>
  );
}

function Page({ path, session }: { path: string; session: Session }) {
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const edited = isEdited(draft);
  useEffect(() => {
    if (!edited) {
      return;
    }
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [edited]);
  if (path === "/") {
    return <Overview session={session} />;
  }
  if (path === "/machines") {
    return <Machines />;
  }
  if (path === "/users") {
    return <Users user={session.user} />;
  }
  if (path === "/settings") {
    return <Settings />;
  }
  if (path === "/dns") {
    return <Dns />;
  }
  if (path === "/keys") {
    return <Keys user={session.user} />;
  }
  if (path === "/policy") {
    return <Policy draft={draft} setDraft={setDraft} />;
  }
  const machine = /^\/machines\/(\d+)$/.exec(path)?.[1];
  return machine ? <MachinePage key={machine} id={machine} /> : <NotFound />;
}

function Overview({ session }: { session: Session }) {
  const { user } = session;
  const role = ROLES[user.role];
  const expires = new Date(session.expires);
  return (
    <>
      <h1>Overview</h1>
      <dl className="facts">
        <dt>Signed in as</dt>
        <dd>{user.login}</dd>
        {user.email && user.email !== user.login && (
          <>
            <dt>E-mail</dt>
            <dd>{user.email}</dd>
          </>
        )}
        <dt>Role</dt>
        <dd>
          {role.name}
          <p className="quiet">{role.may}</p>
        </dd>
        <dt>Session ends</dt>
        <dd>
          <time dateTime={session.expires}>{expires.toLocaleString()}</time>
        </dd>
      </dl>
    </>
  );
}

function NotFound() {
  return (
    <>
      <h1>Page not found</h1>
      <p>
        There is no such page in the console. <Link to="/">Back to the overview</Link>
      </p>
    </>
  );
}
