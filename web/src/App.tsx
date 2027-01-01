import { type Dispatch, type SetStateAction, useCallback, useEffect, useRef, useState } from "react";
import { type Session, describe, fetchSession, signOut } from "./api";
import { Boundary } from "./broken";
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
  // Kept here and not with the policy page, so that neither a look at
  // another page nor the end of the session loses what was typed.
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const owner = useRef<number | null>(null);
  // Only the newest look at the session counts, and none that was on its
  // way when the person signed out.
  const newest = useRef(0);

  /** Look who is signed in now, and say whether anybody is. */
  const look = useCallback(async (): Promise<boolean> => {
    newest.current += 1;
    const mine = newest.current;
    const session = await fetchSession();
    if (mine !== newest.current) {
      return session !== null;
    }
    if (!session) {
      setDraft((now) => (isEdited(now) ? now : null));
      setState({ at: "signed-out" });
      return false;
    }
    // What one person typed is not for the next.
    if (owner.current !== session.user.id) {
      owner.current = session.user.id;
      setDraft(null);
    }
    setState((now) =>
      // The same session is left alone, or every page would load again.
      now.at === "signed-in" && JSON.stringify(now.session) === JSON.stringify(session)
        ? now
        : { at: "signed-in", session },
    );
    return true;
  }, []);

  /** No answer: what is shown stays, and the next request says why. */
  const failed = useCallback((error: unknown) => {
    setState((now) => (now.at === "loading" ? { at: "failed", why: describe(error) } : now));
  }, []);

  const load = useCallback(() => {
    setState({ at: "loading" });
    look().catch(failed);
  }, [look, failed]);
  useEffect(load, [load]);

  // The person may have signed in again in another tab, which gives the
  // whole browser a new session.
  useEffect(() => {
    const back = () => {
      look().catch(failed);
    };
    window.addEventListener("focus", back);
    return () => window.removeEventListener("focus", back);
  }, [look, failed]);

  const edited = isEdited(draft);
  useEffect(() => {
    if (!edited) {
      return;
    }
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [edited]);

  /** The server says that the session has ended. */
  const ended = useCallback(() => {
    newest.current += 1;
    setDraft((now) => (isEdited(now) ? now : null));
    setState({ at: "signed-out" });
  }, []);
  /** The person has ended it. */
  const left = useCallback(() => {
    newest.current += 1;
    setDraft(null);
    setState({ at: "signed-out" });
  }, []);

  switch (state.at) {
    case "loading":
      return (
        <main className="center" aria-busy="true">
          <p className="quiet">Loading…</p>
        </main>
      );
    case "signed-out":
      return edited ? <SignInAgain look={look} /> : <SignIn />;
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
      return (
        <Console
          key={state.session.user.id}
          session={state.session}
          draft={draft}
          setDraft={setDraft}
          onEnded={ended}
          onLeft={left}
        />
      );
  }
}

/**
 * Shown when the session ended under changes that are not saved. They
 * are in this tab alone, so signing in happens in another.
 */
function SignInAgain({ look }: { look: () => Promise<boolean> }) {
  const [problem, setProblem] = useState<string | null>(null);
  const goOn = () => {
    look().then(
      (signedIn) => setProblem(signedIn ? null : "Nobody is signed in with this browser yet."),
      (error: unknown) => setProblem(describe(error)),
    );
  };
  return (
    <main className="center">
      <section className="card">
        <p className="brand">rustscale</p>
        <h1>Your session has ended</h1>
        <p>
          Your changes to the access policy are not saved. They are kept in this tab as long as it
          is open: sign in again in a new tab, with the same account, and come back to this one.
        </p>
        {problem && (
          <p className="problem inset" role="alert">
            {problem}
          </p>
        )}
        <div className="buttons start">
          <a className="button primary" href="/admin/login" target="_blank" rel="noopener">
            Sign in in a new tab
          </a>
          <button type="button" onClick={goOn}>
            Continue
          </button>
        </div>
      </section>
    </main>
  );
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
  draft: PolicyDraft | null;
  setDraft: Dispatch<SetStateAction<PolicyDraft | null>>;
  /** The session has ended by itself, or was ended by someone else. */
  onEnded: () => void;
  /** The person has signed out. */
  onLeft: () => void;
}

function Console({ session, draft, setDraft, onEnded, onLeft }: ConsoleProps) {
  const path = usePath();
  const [problem, setProblem] = useState<string | null>(null);
  const leave = useCallback(() => {
    signOut(session).then(onLeft, (error: unknown) => setProblem(describe(error)));
  }, [session, onLeft]);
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
        <ServerProvider session={session} onSignedOut={onEnded}>
          {/* By path, so that another page is tried afresh. */}
          <Boundary key={path}>
            <Page path={path} session={session} draft={draft} setDraft={setDraft} />
          </Boundary>
        </ServerProvider>
      </main>
    </div>
  );
}

interface PageProps extends Pick<ConsoleProps, "session" | "draft" | "setDraft"> {
  path: string;
}

function Page({ path, session, draft, setDraft }: PageProps) {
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
