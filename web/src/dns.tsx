// The DNS page: how machines look up names.

import { type ReactNode, useState } from "react";
import { ApiError } from "./api";
import { Dialog } from "./dialog";
import { useLoaded, useServer } from "./server";
import { ZONES_PATH, type Zones } from "./zones";

const PATH = "/api/v2/tailnet/-/dns";

interface Address {
  address: string;
  /** Whether a machine that uses an exit node asks it all the same. */
  useWithExitNode: boolean;
}

interface Configuration {
  nameservers: Address[];
  splitDNS: Record<string, Address[]>;
  searchPaths: string[];
  preferences: { overrideLocalDNS: boolean; magicDNS: boolean };
}

/** As the server sends it: without the lists that are empty. */
type Answer = Partial<Configuration> & Pick<Configuration, "preferences">;

type Setting =
  | "magic_dns"
  | "nameservers"
  | "override_local_dns"
  | "split"
  | "search_domains";

/** What Tailscale's API has no place for. */
interface Surroundings {
  base_domain: string;
  /** The settings the server's configuration file has. */
  fixed: Setting[];
  extra_records: { name: string; address: string }[];
}

/** What a person is asked about. */
type Asking =
  | { about: "magic-dns"; on: boolean }
  | { about: "override"; on: boolean }
  | { about: "nameservers" }
  | { about: "search-domains" }
  | { about: "split"; domain: string | null }
  | { about: "split-removal"; domain: string }
  | { about: "zone" }
  | { about: "zone-removal"; zone: string };

const addresses = (list: Address[]) => list.map(({ address }) => address);

/** One entry to a line, or with commas or spaces between. */
const parseList = (text: string) => text.split(/[\s,]+/).filter(Boolean);

export function Dns() {
  const { may } = useServer();
  const { data: answer, problem, reload } = useLoaded<Answer>(`${PATH}/configuration`);
  const data: Configuration | null = answer && {
    nameservers: [],
    splitDNS: {},
    searchPaths: [],
    ...answer,
  };
  const around = useLoaded<Surroundings>("/admin/api/dns");
  const zones = useLoaded<Zones>(ZONES_PATH);
  const [asking, setAsking] = useState<Asking | null>(null);
  const failed = problem ?? around.problem ?? zones.problem;

  return (
    <>
      <h1>DNS</h1>
      {failed && (
        <p className="problem inset" role="alert">
          {failed.message}
        </p>
      )}
      {!(data && around.data && zones.data) && !failed && <p className="quiet">Loading…</p>}
      {data && around.data && zones.data && (
        <Sections
          settings={data}
          around={around.data}
          zones={zones.data.zones}
          onAsk={may("write-dns") ? setAsking : null}
        />
      )}
      {data && asking && (
        <Change
          asking={asking}
          settings={data}
          onDone={async () => {
            await Promise.all([reload(), zones.reload()]);
          }}
          onClose={() => setAsking(null)}
        />
      )}
    </>
  );
}

interface SectionsProps {
  settings: Configuration;
  around: Surroundings;
  zones: string[];
  /** `null` for a person who may only look. */
  onAsk: ((asking: Asking) => void) | null;
}

function Sections({ settings, around, zones, onAsk }: SectionsProps) {
  const { magicDNS, overrideLocalDNS } = settings.preferences;
  const split = Object.entries(settings.splitDNS).sort(([a], [b]) => a.localeCompare(b));
  /** The buttons that change `setting`, or why there are none. */
  const actions = (setting: Setting, buttons: ReactNode) =>
    around.fixed.includes(setting) ? (
      <p className="quiet locked">Set in the server's configuration file.</p>
    ) : (
      onAsk && <div className="buttons start">{buttons}</div>
    );
  const button = (label: string, asking: Asking) => (
    <button type="button" onClick={() => onAsk?.(asking)}>
      {label}
    </button>
  );
  const splitOpen = onAsk !== null && !around.fixed.includes("split");

  return (
    <>
      <section aria-labelledby="magic-dns">
        <h2 id="magic-dns">MagicDNS</h2>
        <span className={magicDNS ? "state on" : "state"}>{magicDNS ? "On" : "Off"}</span>
        <p className="quiet">
          When it is on, machines find each other by name, such as{" "}
          <code>laptop.{around.base_domain}</code>.
        </p>
        {actions(
          "magic_dns",
          button(magicDNS ? "Turn off MagicDNS" : "Turn on MagicDNS", {
            about: "magic-dns",
            on: !magicDNS,
          }),
        )}
      </section>

      <section aria-labelledby="zones">
        <h2 id="zones">DNS zones</h2>
        <p className="quiet">
          Groups of machines with names of their own, such as one per site. A machine in the zone{" "}
          <code>lisbon</code> is called <code>laptop.lisbon.{around.base_domain}</code>. Place
          machines on their own pages, or with an auth key.
        </p>
        {zones.length === 0 && <p>None.</p>}
        {zones.length > 0 && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Zone</th>
                  <th scope="col">Domain</th>
                  {onAsk && (
                    <th scope="col">
                      <span className="hidden">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {zones.map((zone) => (
                  <tr key={zone}>
                    <td className="name">{zone}</td>
                    <td>
                      <code>
                        {zone}.{around.base_domain}
                      </code>
                    </td>
                    {onAsk && <td>{button("Remove", { about: "zone-removal", zone })}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {onAsk && <div className="buttons start">{button("Add zone", { about: "zone" })}</div>}
      </section>

      <section aria-labelledby="nameservers">
        <h2 id="nameservers">Nameservers</h2>
        <p className="quiet">Asked for every name that nothing else on this page covers.</p>
        <Nameservers
          // Machines do not look at the mark of one that replaces nothing.
          list={
            overrideLocalDNS
              ? settings.nameservers
              : settings.nameservers.map((one) => ({ ...one, useWithExitNode: false }))
          }
          none="None. Machines use the nameservers of the network they are in."
        />
        {actions("nameservers", button("Edit nameservers", { about: "nameservers" }))}
        {settings.nameservers.length > 0 && (
          <>
            <p>
              {overrideLocalDNS
                ? "They replace the nameservers a machine has from its own network."
                : "Only machines that have no nameservers of their own use them, and none while it uses an exit node."}
            </p>
            {actions(
              "override_local_dns",
              button(overrideLocalDNS ? "Stop replacing" : "Replace machines' own", {
                about: "override",
                on: !overrideLocalDNS,
              }),
            )}
          </>
        )}
      </section>

      <section aria-labelledby="split-dns">
        <h2 id="split-dns">Split DNS</h2>
        <p className="quiet">Nameservers that are asked only for the names under one domain.</p>
        {split.length === 0 && <p>None.</p>}
        {split.length > 0 && (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Domain</th>
                  <th scope="col">Nameservers</th>
                  {splitOpen && (
                    <th scope="col">
                      <span className="hidden">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {split.map(([domain, nameservers]) => (
                  <tr key={domain}>
                    <td className="name">{domain}</td>
                    <td>
                      <Nameservers list={nameservers} none="" />
                    </td>
                    {splitOpen && (
                      <td>
                        <div className="buttons flush">
                          {button("Edit", { about: "split", domain })}
                          {button("Remove", { about: "split-removal", domain })}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {actions("split", button("Add domain", { about: "split", domain: null }))}
      </section>

      <section aria-labelledby="search-domains">
        <h2 id="search-domains">Search domains</h2>
        <p className="quiet">
          A machine that looks up a short name tries it under each of these, in this order.
        </p>
        {magicDNS && (
          <p>
            <code>{around.base_domain}</code> <span className="quiet">comes first, for MagicDNS</span>
          </p>
        )}
        <Names names={settings.searchPaths} none={magicDNS ? "No others." : "None."} />
        {actions("search_domains", button("Edit search domains", { about: "search-domains" }))}
      </section>

      {around.extra_records.length > 0 && (
        <section aria-labelledby="extra-records">
          <h2 id="extra-records">Extra records</h2>
          <p className="quiet">
            Names that machines answer themselves. They are set in the server's configuration file.
          </p>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Address</th>
                </tr>
              </thead>
              <tbody>
                {around.extra_records.map(({ name, address }) => (
                  <tr key={`${name} ${address}`}>
                    <td className="name">{name}</td>
                    <td className="address">{address}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

function Names({ names, none }: { names: string[]; none: string }) {
  return <Entries entries={names.map((name) => ({ name, note: "" }))} none={none} />;
}

function Nameservers({ list, none }: { list: Address[]; none: string }) {
  const entries = list.map(({ address, useWithExitNode }) => ({
    name: address,
    note: useWithExitNode ? "also with an exit node" : "",
  }));
  return <Entries entries={entries} none={none} />;
}

function Entries({ entries, none }: { entries: { name: string; note: string }[]; none: string }) {
  if (entries.length === 0) {
    return none ? <p>{none}</p> : null;
  }
  return (
    <ul className="routes">
      {/* The same one twice is allowed, if pointless. */}
      {entries.map(({ name, note }, index) => (
        <li key={`${index} ${name}`}>
          <code>{name}</code>
          {note && <span className="quiet"> {note}</span>}
        </li>
      ))}
    </ul>
  );
}

interface ChangeProps {
  asking: Asking;
  settings: Configuration;
  onDone: () => Promise<void>;
  onClose: () => void;
}

function Change({ asking, settings, onDone, onClose }: ChangeProps) {
  const { get, post, patch, remove } = useServer();
  const [domain, setDomain] = useState("");
  const [text, setText] = useState(() => {
    switch (asking.about) {
      case "nameservers":
        return addresses(settings.nameservers).join("\n");
      case "search-domains":
        return settings.searchPaths.join("\n");
      case "split":
        return addresses((asking.domain && settings.splitDNS[asking.domain]) || []).join("\n");
      default:
        return "";
    }
  });
  /** The nameservers marked for use with an exit node. */
  const [marked, setMarked] = useState<string[]>(() => {
    const list =
      asking.about === "nameservers"
        ? settings.nameservers
        : asking.about === "split" && asking.domain
          ? (settings.splitDNS[asking.domain] ?? [])
          : [];
    return addresses(list.filter(({ useWithExitNode }) => useWithExitNode));
  });
  /** What was typed and ticked. */
  const typed = (): Address[] =>
    parseList(text).map((address) => ({ address, useWithExitNode: marked.includes(address) }));
  /**
   * Change part of the settings where there is no address for it alone:
   * all are sent, as they are now and not as they were when the page was
   * read.
   */
  const changeConfiguration = async (change: (now: Answer) => Partial<Configuration>) => {
    const now = (await get(`${PATH}/configuration`)) as Answer;
    await post(`${PATH}/configuration`, { ...now, ...change(now) });
  };
  const dialog = (
    title: string,
    action: string,
    change: () => Promise<unknown>,
    children: ReactNode,
    danger = false,
  ) => (
    <Dialog
      title={title}
      action={action}
      danger={danger}
      onConfirm={async () => {
        await change();
        await onDone();
      }}
      onClose={onClose}
    >
      {children}
    </Dialog>
  );
  const list = (label: string, hint: string) => (
    <label className="field">
      {label}
      <textarea
        rows={4}
        value={text}
        spellCheck={false}
        autoCapitalize="none"
        onChange={(event) => setText(event.target.value)}
      />
      <span className="quiet block">{hint}</span>
    </label>
  );
  const nameservers = () => (
    <>
      {list(
        "Nameservers",
        "One to a line: IP addresses, or https:// URLs of DNS-over-HTTPS resolvers.",
      )}
      {parseList(text).length > 0 && (
        <fieldset>
          <legend>Use with exit node</legend>
          {[...new Set(parseList(text))].map((address) => (
            <label key={address} className="check">
              <input
                type="checkbox"
                checked={marked.includes(address)}
                onChange={() =>
                  setMarked(
                    marked.includes(address)
                      ? marked.filter((other) => other !== address)
                      : [...marked, address],
                  )
                }
              />
              {address}
            </label>
          ))}
          <p className="quiet">
            A machine that uses an exit node asks the exit node instead of the nameservers that are
            not ticked.
            {asking.about === "nameservers" &&
              !settings.preferences.overrideLocalDNS &&
              " A tick counts only once these replace the nameservers a machine has from its own network."}
          </p>
        </fieldset>
      )}
    </>
  );

  switch (asking.about) {
    case "magic-dns":
      return dialog(
        asking.on ? "Turn on MagicDNS?" : "Turn off MagicDNS?",
        asking.on ? "Turn on" : "Turn off",
        () => post(`${PATH}/preferences`, { magicDNS: asking.on }),
        <p>
          {asking.on
            ? "Machines will find each other by name."
            : "Machines will no longer find each other by name. What reaches a machine by its name stops working; addresses go on working."}
        </p>,
        !asking.on,
      );
    case "override":
      return dialog(
        asking.on ? "Replace machines' own nameservers?" : "Stop replacing machines' nameservers?",
        asking.on ? "Replace" : "Stop replacing",
        () =>
          changeConfiguration((now) => ({
            preferences: { ...now.preferences, overrideLocalDNS: asking.on },
          })),
        <p>
          {asking.on
            ? "Every machine will ask the nameservers on this page, whatever network it is in."
            : "Machines will use the nameservers of the network they are in, and those on this page only if they have none."}
        </p>,
      );
    case "nameservers":
      return dialog(
        "Nameservers",
        "Save",
        () => changeConfiguration(() => ({ nameservers: typed() })),
        nameservers(),
      );
    case "search-domains":
      return dialog(
        "Search domains",
        "Save",
        () => post(`${PATH}/searchpaths`, { searchPaths: parseList(text) }),
        list("Search domains", "One to a line, such as corp.example.com."),
      );
    case "split": {
      const known = asking.domain;
      return dialog(
        known ? `Nameservers for ${known}` : "Add a domain",
        known ? "Save" : "Add",
        async () => {
          const wanted = known ?? domain.trim();
          const list = typed();
          // To the server a domain without any is one to take away.
          if (list.length === 0) {
            throw new ApiError(400, "Give at least one nameserver.");
          }
          if (!known && Object.hasOwn(settings.splitDNS, wanted)) {
            throw new ApiError(400, `${wanted} has nameservers already: edit them instead.`);
          }
          await changeConfiguration((now) => ({ splitDNS: { ...now.splitDNS, [wanted]: list } }));
        },
        <>
          {!known && (
            <label className="field">
              Domain
              <input
                type="text"
                value={domain}
                required
                spellCheck={false}
                autoCapitalize="none"
                placeholder="corp.example.com"
                onChange={(event) => setDomain(event.target.value)}
              />
            </label>
          )}
          {nameservers()}
        </>,
      );
    }
    case "zone":
      return dialog(
        "Add a DNS zone",
        "Add zone",
        () => post(ZONES_PATH, { name: domain.trim() }),
        <label className="field">
          Name
          <input
            type="text"
            value={domain}
            required
            spellCheck={false}
            autoCapitalize="none"
            placeholder="lisbon"
            onChange={(event) => setDomain(event.target.value)}
          />
        </label>,
      );
    case "zone-removal":
      return dialog(
        `Remove the DNS zone ${asking.zone}?`,
        "Remove",
        () => remove(`${ZONES_PATH}/${encodeURIComponent(asking.zone)}`),
        <p>This works once no machine is in it and no auth key places machines there.</p>,
        true,
      );
    case "split-removal":
      return dialog(
        `Remove ${asking.domain}?`,
        "Remove",
        () => patch(`${PATH}/split-dns`, { [asking.domain]: null }),
        <p>Names under it will be asked like any others.</p>,
        true,
      );
  }
}
