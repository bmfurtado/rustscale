// Calls to the server. The console holds no rights of its own: every
// call is authorized by the server against the signed-in person's role.

export type Role =
  | "owner"
  | "admin"
  | "network-admin"
  | "it-admin"
  | "billing-admin"
  | "auditor"
  | "member";

export interface SessionUser {
  id: number;
  /** What the user is known by in the policy and to peers. */
  login: string;
  display_name?: string;
  email?: string;
  role: Role;
}

/** What a role may let a person do, by the server's names. */
export type Action =
  | "read-keys"
  | "write-keys"
  | "read-tokens"
  | "write-tokens"
  | "read-devices"
  | "write-devices"
  | "read-routes"
  | "write-routes"
  | "read-policy"
  | "write-policy"
  | "read-settings"
  | "write-settings"
  | "read-dns"
  | "write-dns"
  | "place-devices"
  | "read-users"
  | "write-users"
  | "read-audit-log";

export interface Session {
  user: SessionUser;
  /** What to offer the person. The server decides again each time. */
  may: Action[];
  /** Sent back with every request that changes something. */
  csrf: string;
  /** When the session ends if nothing ends it sooner, in RFC 3339. */
  expires: string;
}

const CSRF_HEADER = "x-rustscale-csrf";
/**
 * Marks what the console reads again by itself, so that a page nobody is
 * at does not keep its session from going idle.
 */
export const BACKGROUND = { "x-rustscale-background": "1" };

/** The server answered, and not with what was asked for. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function failure(response: Response): Promise<ApiError> {
  let message = `The server answered ${response.status}.`;
  try {
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "message" in body) {
      message = String(body.message);
    }
  } catch {
    // Not JSON: the status says what there is to say.
  }
  return new ApiError(response.status, message);
}

/** Who is signed in with this browser, or `null` if nobody is. */
export async function fetchSession(): Promise<Session | null> {
  const response = await fetch("/admin/api/session", {
    headers: { accept: "application/json" },
  });
  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw await failure(response);
  }
  return (await response.json()) as Session;
}

/** End this browser's session. */
export async function signOut(session: Session): Promise<void> {
  const response = await fetch("/admin/logout", {
    method: "POST",
    headers: { [CSRF_HEADER]: session.csrf },
  });
  // Already signed out is as good as signed out.
  if (!response.ok && response.status !== 401) {
    throw await failure(response);
  }
}

export type Method = "GET" | "POST" | "PATCH" | "DELETE";

export interface Sent {
  headers?: Record<string, string>;
  body?: string;
}

/**
 * Call the server as the signed-in person: a path of the API under
 * `/api/v2`, or of the console's own `/admin/api`. Fails if the server
 * refuses.
 */
export async function callServer(
  session: Session,
  method: Method,
  path: string,
  { headers, body }: Sent = {},
): Promise<Response> {
  const forgery: Record<string, string> = method === "GET" ? {} : { [CSRF_HEADER]: session.csrf };
  const response = await fetch(path, {
    method,
    headers: { accept: "application/json", ...headers, ...forgery },
    body,
    cache: "no-store",
  });
  if (!response.ok) {
    throw await failure(response);
  }
  return response;
}

export function describe(error: unknown): string {
  // A request that got no answer fails with the browser's own words.
  return error instanceof ApiError ? error.message : "The server could not be reached.";
}
