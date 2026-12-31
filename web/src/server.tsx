// The server as the console's pages use it: calls made as the signed-in
// person, and data that is read again from time to time.

import {
  type ReactNode,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type Action,
  ApiError,
  type Method,
  type Sent,
  type Session,
  callServer,
  describe,
} from "./api";

interface Server {
  /** A call whose answer is not JSON, or whose headers matter. */
  send: (method: Method, path: string, sent?: Sent) => Promise<Response>;
  get: (path: string) => Promise<unknown>;
  post: (path: string, body?: unknown) => Promise<unknown>;
  patch: (path: string, body: unknown) => Promise<unknown>;
  remove: (path: string) => Promise<unknown>;
  /** Whether to offer the person something of this kind. */
  may: (action: Action) => boolean;
}

const ServerContext = createContext<Server | null>(null);

interface ServerProviderProps {
  session: Session;
  onSignedOut: () => void;
  children: ReactNode;
}

export function ServerProvider({ session, onSignedOut, children }: ServerProviderProps) {
  const server = useMemo<Server>(() => {
    const send = async (method: Method, path: string, sent?: Sent) => {
      try {
        return await callServer(session, method, path, sent);
      } catch (error) {
        // The session has ended, or was ended by someone else.
        if (error instanceof ApiError && error.status === 401) {
          onSignedOut();
        }
        throw error;
      }
    };
    /** What the server answers, or `null` where it answers nothing. */
    const call = async (method: Method, path: string, body?: unknown): Promise<unknown> => {
      const json = { headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
      const response = await send(method, path, body === undefined ? undefined : json);
      const text = await response.text();
      return text ? (JSON.parse(text) as unknown) : null;
    };
    return {
      send,
      get: (path) => call("GET", path),
      post: (path, body) => call("POST", path, body),
      patch: (path, body) => call("PATCH", path, body),
      remove: (path) => call("DELETE", path),
      may: (action) => session.may.includes(action),
    };
  }, [session, onSignedOut]);
  return <ServerContext value={server}>{children}</ServerContext>;
}

export function useServer(): Server {
  const server = useContext(ServerContext);
  if (!server) {
    throw new Error("useServer is for the pages of a signed-in person");
  }
  return server;
}

/** How often a page that is being looked at reads its data again. */
const REFRESH_MS = 15_000;

interface Loaded<T> {
  /** The newest answer, kept while a later request fails. */
  data: T | null;
  /** Why the last request failed, if it did. */
  problem: ApiError | null;
  reload: () => Promise<void>;
}

/** What the server answers at `path`, read again every few seconds. */
export function useLoaded<T>(path: string): Loaded<T> {
  const { get } = useServer();
  const [data, setData] = useState<T | null>(null);
  const [problem, setProblem] = useState<ApiError | null>(null);
  // Only the newest request counts: an answer that was on its way when a
  // change was made shows what was there before it.
  const newest = useRef(0);

  const reload = useCallback(async () => {
    newest.current += 1;
    const mine = newest.current;
    try {
      const answer = (await get(path)) as T;
      if (mine === newest.current) {
        setData(answer);
        setProblem(null);
      }
    } catch (error) {
      if (mine === newest.current) {
        setProblem(error instanceof ApiError ? error : new ApiError(0, describe(error)));
      }
    }
  }, [get, path]);

  useEffect(() => {
    void reload();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void reload();
      }
    }, REFRESH_MS);
    return () => {
      window.clearInterval(timer);
      newest.current += 1;
    };
  }, [reload]);

  return { data, problem, reload };
}
