// The Settings page: what holds for the whole tailnet.

import { useState } from "react";
import { Dialog } from "./dialog";
import { useLoaded, useServer } from "./server";

const PATH = "/api/v2/tailnet/-/settings";

interface TailnetSettings {
  devicesApprovalOn: boolean;
  devicesAutoUpdatesOn: boolean;
}

const APPROVAL_ON =
  "New machines wait on the Machines page until an administrator approves them. Machines that have joined already stay as they are.";
const APPROVAL_OFF =
  "New machines are let in as soon as they join. Machines that are waiting go on waiting until they are approved.";

export function Settings() {
  const { may, patch } = useServer();
  const { data, problem, reload } = useLoaded<TailnetSettings>(PATH);
  /** What device approval is asked to become. */
  const [asking, setAsking] = useState<boolean | null>(null);
  const onOff = (on: boolean) => (
    <span className={on ? "state on" : "state"}>{on ? "On" : "Off"}</span>
  );

  return (
    <>
      <h1>Settings</h1>
      {problem && (
        <p className="problem inset" role="alert">
          {problem.message}
        </p>
      )}
      {!data && !problem && <p className="quiet">Loading…</p>}
      {data && (
        <dl className="facts">
          <dt>Device approval</dt>
          <dd>
            {onOff(data.devicesApprovalOn)}
            <p className="quiet">
              When it is on, a new machine reaches nothing until an administrator approves it on its
              page, unless it joined with a pre-approved key.
            </p>
            {may("write-settings") && (
              <button type="button" onClick={() => setAsking(!data.devicesApprovalOn)}>
                {data.devicesApprovalOn ? "Turn off device approval" : "Turn on device approval"}
              </button>
            )}
          </dd>
          <dt>Automatic updates</dt>
          <dd>
            {onOff(data.devicesAutoUpdatesOn)}
            <p className="quiet">
              Whether clients update themselves unless told otherwise on the machine. It is set in
              the server's configuration file.
            </p>
          </dd>
        </dl>
      )}
      {asking !== null && (
        <Dialog
          title={asking ? "Turn on device approval?" : "Turn off device approval?"}
          action={asking ? "Turn on" : "Turn off"}
          onConfirm={async () => {
            await patch(PATH, { devicesApprovalOn: asking });
            await reload();
          }}
          onClose={() => setAsking(null)}
        >
          <p>{asking ? APPROVAL_ON : APPROVAL_OFF}</p>
        </Dialog>
      )}
    </>
  );
}
