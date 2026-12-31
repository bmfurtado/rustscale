import type { Role } from "./api";

interface RoleText {
  name: string;
  /** What the role may do, as Tailscale's roles do. */
  may: string;
}

export const ROLES: Record<Role, RoleText> = {
  owner: {
    name: "Owner",
    may: "May change everything, including who holds which role.",
  },
  admin: {
    name: "Admin",
    may: "May change everything, including who holds which role.",
  },
  "network-admin": {
    name: "Network admin",
    may: "May change the policy file, DNS and which routes machines serve, and create keys. Sees everything else without changing it.",
  },
  "it-admin": {
    name: "IT admin",
    may: "May change machines, users and the tailnet's settings, such as device approval, and create keys. Sees the policy file, DNS and routes without changing them.",
  },
  "billing-admin": {
    name: "Billing admin",
    may: "Sees everything and changes nothing.",
  },
  auditor: {
    name: "Auditor",
    may: "Sees everything and changes nothing.",
  },
  member: {
    name: "Member",
    may: "Has no access to the console.",
  },
};
