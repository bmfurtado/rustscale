// A dialog that asks before something is done, with what is needed to
// do it.

import { type ReactNode, type SubmitEvent, useCallback, useEffect, useId, useRef, useState } from "react";
import { describe } from "./api";

interface DialogProps {
  title: string;
  /** What the button that does it says. */
  action: string;
  /** Whether it takes something away that is not simply put back. */
  danger?: boolean;
  /** Does it. The dialog closes when it is done and says why it failed. */
  onConfirm: () => Promise<void>;
  onClose: () => void;
  children: ReactNode;
}

export function Dialog({ title, action, danger, onConfirm, onClose, children }: DialogProps) {
  const element = useRef<HTMLDialogElement>(null);
  const heading = useId();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    const dialog = element.current;
    // The browser keeps the focus in a modal dialog, and gives it back.
    dialog?.showModal();
    return () => dialog?.close();
  }, []);

  const submit = useCallback(
    (event: SubmitEvent<HTMLFormElement>) => {
      event.preventDefault();
      setBusy(true);
      setProblem(null);
      onConfirm().then(onClose, (error: unknown) => {
        setBusy(false);
        setProblem(describe(error));
      });
    },
    [onConfirm, onClose],
  );

  return (
    <dialog
      ref={element}
      aria-labelledby={heading}
      onCancel={(event) => {
        // Escape. What is under way is waited for.
        event.preventDefault();
        if (!busy) {
          onClose();
        }
      }}
    >
      <form onSubmit={submit}>
        <h2 id={heading}>{title}</h2>
        {children}
        {problem && (
          <p className="problem inset" role="alert">
            {problem}
          </p>
        )}
        <div className="buttons">
          <button type="button" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className={danger ? "danger" : "primary"} disabled={busy}>
            {busy ? "Working…" : action}
          </button>
        </div>
      </form>
    </dialog>
  );
}
