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

export interface Session {
  user: SessionUser;
  /** Sent back with every request that changes something. */
  csrf: string;
  /** When the session ends if nothing ends it sooner, in RFC 3339. */
  expires: string;
}

const CSRF_HEADER = "x-rustscale-csrf";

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
