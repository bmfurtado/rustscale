// Devices as the API describes them, and what the console says of them.

export interface Device {
  id: string;
  addresses: string[];
  /** The full name in MagicDNS. */
  name: string;
  /** What the device calls itself. */
  hostname: string;
  user: string;
  tags?: string[];
  /** The DNS zone the device is in, if any. */
  zone?: string;
  authorized: boolean;
  keyExpiryDisabled: boolean;
  /** In RFC 3339. Means nothing where key expiry is disabled. */
  expires: string;
  created: string;
  connectedToControl: boolean;
  /** Left out for a machine that never was connected. */
  lastSeen?: string;
  isEphemeral: boolean;
  blocksIncomingConnections: boolean;
  clientVersion: string;
  updateAvailable: boolean;
  os: string;
  nodeKey: string;
  machineKey: string;
  advertisedRoutes?: string[];
  enabledRoutes?: string[];
}

/** The name alone, without any domain. */
export function label(device: Device): string {
  return device.name.split(".", 1)[0] || device.name;
}

/** The name without the tailnet's domain: `nas`, or `nas.lisbon` in a zone. */
export function shortName(device: Device): string {
  return device.zone ? `${label(device)}.${device.zone}` : label(device);
}

export function keyExpired(device: Device): boolean {
  return !device.keyExpiryDisabled && Date.parse(device.expires) <= Date.now();
}

/** Who the device belongs to: its tags, or else its user. */
export function owner(device: Device): string {
  return device.tags?.length ? device.tags.join(", ") : device.user;
}

/** The version as people write it: `1.92.3` of `1.92.3-t1234-g5678`. */
export function shortVersion(device: Device): string {
  return device.clientVersion.split("-", 1)[0] ?? "";
}

const EXIT_ROUTES = ["0.0.0.0/0", "::/0"];

/** A route to switch on or off: a prefix, or being an exit node. */
export interface RouteChoice {
  label: string;
  /** An exit node is the two routes to everywhere, always together. */
  prefixes: string[];
  advertised: boolean;
  enabled: boolean;
}

/** Every route the device offers or has enabled, exit node last. */
export function routeChoices(device: Device): RouteChoice[] {
  const advertised = new Set(device.advertisedRoutes);
  const enabled = new Set(device.enabledRoutes);
  const all = [...new Set([...advertised, ...enabled])];
  const choices = all
    .filter((prefix) => !EXIT_ROUTES.includes(prefix))
    .sort()
    .map((prefix) => ({
      label: prefix,
      prefixes: [prefix],
      advertised: advertised.has(prefix),
      enabled: enabled.has(prefix),
    }));
  if (all.some((prefix) => EXIT_ROUTES.includes(prefix))) {
    choices.push({
      label: "Use as exit node",
      prefixes: EXIT_ROUTES,
      advertised: EXIT_ROUTES.some((prefix) => advertised.has(prefix)),
      enabled: EXIT_ROUTES.some((prefix) => enabled.has(prefix)),
    });
  }
  return choices;
}

export interface Badge {
  text: string;
  /** Whether someone should do something about it. */
  attention: boolean;
}

export function badges(device: Device): Badge[] {
  const found: Badge[] = [];
  const add = (text: string, attention = false) => found.push({ text, attention });
  if (!device.authorized) {
    add("Needs approval", true);
  }
  if (keyExpired(device)) {
    add("Expired", true);
  }
  const routes = routeChoices(device);
  if (routes.some((route) => route.advertised && !route.enabled)) {
    add("Routes to review", true);
  }
  if (routes.some((route) => route.enabled && route.prefixes !== EXIT_ROUTES)) {
    add("Subnets");
  }
  if (routes.some((route) => route.enabled && route.prefixes === EXIT_ROUTES)) {
    add("Exit node");
  }
  if (device.keyExpiryDisabled) {
    add("Expiry disabled");
  }
  if (device.isEphemeral) {
    add("Ephemeral");
  }
  if (device.updateAvailable) {
    add("Update available");
  }
  return found;
}

/** Whether every word of `search` is somewhere in what is shown of it. */
export function matches(device: Device, search: string): boolean {
  const text = [
    device.name,
    device.hostname,
    device.user,
    ...(device.tags ?? []),
    ...device.addresses,
    device.os,
    device.clientVersion,
    device.connectedToControl ? "connected" : "offline",
    ...badges(device).map((badge) => badge.text),
  ]
    .join("\n")
    .toLowerCase();
  return search
    .toLowerCase()
    .split(/\s+/)
    .every((word) => text.includes(word));
}
