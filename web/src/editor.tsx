// The editor of the policy file: CodeMirror, set up for HuJSON, which is
// JSON with comments and trailing commas.

import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  HighlightStyle,
  StreamLanguage,
  bracketMatching,
  indentUnit,
  syntaxHighlighting,
} from "@codemirror/language";
import { json } from "@codemirror/legacy-modes/mode/javascript";
import { highlightSelectionMatches, search, searchKeymap } from "@codemirror/search";
import { EditorState } from "@codemirror/state";
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightSpecialChars,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { useEffect, useRef } from "react";

const hujson = StreamLanguage.define({
  ...json,
  token(stream, state) {
    const style = json.token(stream, state);
    // The mode calls a name a string as well, which would colour it.
    return style?.includes("property") ? "propertyName" : style;
  },
  languageData: {
    ...json.languageData,
    commentTokens: { line: "//", block: { open: "/*", close: "*/" } },
  },
});

const colours = HighlightStyle.define([
  { tag: tags.string, color: "var(--code-string)" },
  { tag: tags.propertyName, color: "var(--code-name)" },
  { tag: [tags.number, tags.bool, tags.null, tags.atom], color: "var(--code-value)" },
  { tag: tags.comment, color: "var(--quiet)", fontStyle: "italic" },
]);

const look = EditorView.theme({
  "&": { height: "100%", color: "var(--text)", backgroundColor: "var(--surface)" },
  "&.cm-focused": { outline: "none" },
  ".cm-scroller": { fontFamily: "ui-monospace, monospace", fontSize: "0.85rem", lineHeight: "1.55" },
  ".cm-content": { caretColor: "var(--text)" },
  ".cm-cursor": { borderLeftColor: "var(--text)" },
  ".cm-gutters": {
    color: "var(--quiet)",
    backgroundColor: "var(--surface)",
    borderRight: "1px solid var(--line)",
  },
  ".cm-activeLine": { backgroundColor: "color-mix(in srgb, var(--accent) 7%, transparent)" },
  "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground":
    { background: "color-mix(in srgb, var(--accent) 28%, transparent)" },
  "&.cm-focused .cm-matchingBracket": {
    backgroundColor: "color-mix(in srgb, var(--accent) 25%, transparent)",
  },
  ".cm-panels": { color: "var(--text)", backgroundColor: "var(--bg)" },
  ".cm-panels input, .cm-panels button": {
    color: "var(--text)",
    background: "var(--surface)",
    border: "1px solid var(--line)",
  },
});

interface EditorProps {
  label: string;
  /** The text to start from. A new `key` starts over from another. */
  initial: string;
  readOnly: boolean;
  onChange: (text: string) => void;
}

export function Editor({ label, initial, readOnly, onChange }: EditorProps) {
  const host = useRef<HTMLDivElement>(null);
  const changed = useRef(onChange);
  useEffect(() => {
    changed.current = onChange;
  }, [onChange]);

  // The editor keeps its own text, so what it was made with counts once.
  const start = useRef({ label, initial, readOnly });
  useEffect(() => {
    const element = host.current;
    if (!element) {
      return;
    }
    // In a shadow tree the editor's styles are a style sheet object. In
    // the page itself they would be a style element, which the console's
    // content security policy refuses.
    const root = element.shadowRoot ?? element.attachShadow({ mode: "open" });
    const { label, initial, readOnly } = start.current;
    const view = new EditorView({
      root,
      parent: root,
      state: EditorState.create({
        doc: initial,
        extensions: [
          lineNumbers(),
          highlightSpecialChars(),
          history(),
          drawSelection(),
          bracketMatching(),
          highlightActiveLine(),
          highlightSelectionMatches(),
          search({ top: true }),
          // Tab moves on to the next control, as everywhere on the page.
          keymap.of([...defaultKeymap, ...historyKeymap, ...searchKeymap]),
          indentUnit.of("\t"),
          EditorState.tabSize.of(4),
          hujson,
          syntaxHighlighting(colours),
          look,
          EditorState.readOnly.of(readOnly),
          EditorView.contentAttributes.of({ "aria-label": label }),
          EditorView.updateListener.of((update) => {
            if (update.docChanged) {
              changed.current(update.state.doc.toString());
            }
          }),
        ],
      }),
    });
    return () => view.destroy();
  }, []);

  return <div ref={host} className="editor" />;
}
