// The policy page: the tailnet's policy file, to read, check and save.

import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { ApiError, describe } from "./api";
import { Dialog } from "./dialog";
import { useServer } from "./server";

// Most of the console's code is the editor's, so it is loaded when it is
// needed.
const Editor = lazy(() => import("./editor").then(({ Editor }) => ({ default: Editor })));

const PATH = "/api/v2/tailnet/-/acl";
const HUJSON = "application/hujson";

/**
 * A list, after any comments. The server takes one for tests to run
 * against the file in force, and answers about that file. A comment can
 * match in one way only: with more, the time this takes doubles with each
 * comment the file starts with.
 */
const LIST = /^(?:\s|\/\/[^\n]*\n|\/\*(?:[^*]|\*(?!\/))*\*\/)*\[/;

/** The policy file as it was read, and what has been made of it. */
export interface PolicyDraft {
  /** Tells one reading of the file from the next. */
  reading: number;
  /** The version that was read, which a save must still find there. */
  version: string;
  saved: string;
  text: string;
}

export function isEdited(draft: PolicyDraft | null): boolean {
  return draft !== null && draft.text !== draft.saved;
}

interface PolicyProps {
  /** Kept outside the page, so that a look at another loses nothing. */
  draft: PolicyDraft | null;
  setDraft: (change: (now: PolicyDraft | null) => PolicyDraft | null) => void;
}

interface Verdict {
  ok: boolean;
  text: string;
  /** The file it is about: it says nothing about one changed since. */
  file?: string;
}

async function reading(response: Response): Promise<PolicyDraft> {
  const text = await response.text();
  // A proxy that compresses the answer marks its version as weak.
  const version = (response.headers.get("etag") ?? "").replace(/^W\//, "");
  return { reading: Date.now(), version, saved: text, text };
}

export function Policy({ draft, setDraft }: PolicyProps) {
  const { send, may } = useServer();
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [asking, setAsking] = useState<"save" | "discard" | null>(null);
  const [busy, setBusy] = useState(false);
  const writes = may("write-policy");
  const edited = isEdited(draft);

  const load = useCallback(
    async () => reading(await send("GET", PATH, { headers: { accept: HUJSON } })),
    [send],
  );

  // Read again on every visit, unless there are changes to keep, also
  // those made while it is being read.
  const [before] = useState(draft);
  useEffect(() => {
    if (isEdited(before)) {
      return;
    }
    load().then(
      (file) => setDraft((now) => (now === before ? file : now)),
      (error: unknown) => setVerdict({ ok: false, text: describe(error) }),
    );
  }, [before, load, setDraft]);

  const change = useCallback(
    (text: string) => {
      setVerdict(null);
      setDraft((now) => now && { ...now, text });
    },
    [setDraft],
  );

  const check = async (text: string) => {
    if (LIST.test(text)) {
      setVerdict({ ok: false, text: "This is a list of tests, not a policy file.", file: text });
      return;
    }
    setBusy(true);
    try {
      const response = await send("POST", `${PATH}/validate`, { body: text });
      const answer = (await response.json()) as { message?: string };
      setVerdict(
        answer.message
          ? { ok: false, text: answer.message, file: text }
          : { ok: true, text: "The file is valid and its tests pass.", file: text },
      );
    } catch (error) {
      setVerdict({ ok: false, text: describe(error) });
    }
    setBusy(false);
  };

  const save = async (file: PolicyDraft) => {
    let response: Response;
    try {
      response = await send("POST", PATH, {
        headers: { accept: HUJSON, "if-match": file.version },
        body: file.text,
      });
    } catch (error) {
      if (error instanceof ApiError && error.status === 412) {
        throw new ApiError(
          412,
          "Someone else has saved the policy file since you opened it. Copy what you changed, discard your changes to see the new file, and make them there.",
        );
      }
      throw error;
    }
    const now = await reading(response);
    setDraft(() => now);
    setVerdict({ ok: true, text: "Saved. The policy is in force." });
  };

  const removes = draft !== null && draft.text.trim() === "";
  return (
    <>
      <h1>Access policy</h1>
      <p className="quiet">
        Who may reach what in the tailnet, in JSON that may have comments.{" "}
        {!writes && "Your role lets you read it, not change it."}
      </p>
      {verdict && (verdict.file === undefined || verdict.file === draft?.text) && (
        <p
          className={verdict.ok ? "callout notice" : "problem inset verdict"}
          role={verdict.ok ? "status" : "alert"}
        >
          {verdict.text}
        </p>
      )}
      {!draft && !verdict && <p className="quiet">Loading…</p>}
      {draft && (
        <>
          <Suspense fallback={<div className="editor" aria-busy="true" />}>
            <Editor
              key={draft.reading}
              label="Policy file"
              initial={draft.text}
              readOnly={!writes}
              onChange={change}
            />
          </Suspense>
          {writes && (
            <div className="buttons start">
              <button
                type="button"
                className="primary"
                disabled={!edited}
                onClick={() => setAsking("save")}
              >
                Save
              </button>
              <button
                type="button"
                disabled={busy || removes}
                onClick={() => void check(draft.text)}
              >
                Check
              </button>
              <button type="button" disabled={!edited} onClick={() => setAsking("discard")}>
                Discard changes
              </button>
              {edited && <span className="quiet unsaved">Not saved yet</span>}
            </div>
          )}
        </>
      )}
      {draft && asking === "save" && (
        <Dialog
          title={removes ? "Remove the policy file?" : "Save the policy file?"}
          action={removes ? "Remove policy" : "Save policy"}
          danger={removes}
          onConfirm={() => save(draft)}
          onClose={() => setAsking(null)}
        >
          <p>
            {removes
              ? "The file is empty. Without a policy file, the default in the server's configuration decides what machines reach."
              : "It takes effect on every machine at once. A file with a mistake, or with a test that fails, is refused and changes nothing."}
          </p>
        </Dialog>
      )}
      {asking === "discard" && (
        <Dialog
          title="Discard your changes?"
          action="Discard changes"
          danger
          onConfirm={async () => {
            const file = await load();
            setDraft(() => file);
            setVerdict(null);
          }}
          onClose={() => setAsking(null)}
        >
          <p>The file is read from the server again, as it is there now.</p>
        </Dialog>
      )}
    </>
  );
}
