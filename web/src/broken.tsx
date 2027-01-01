// What is shown in the place of a page that cannot be.

import { Component, type ReactNode } from "react";

interface BoundaryProps {
  children: ReactNode;
}

/**
 * Keeps a page that fails from taking the console with it. The likely
 * failure is the policy editor's: it is loaded when it is first needed,
 * and its file is gone if the server was upgraded since the console was.
 */
export class Boundary extends Component<BoundaryProps, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) {
      return this.props.children;
    }
    return (
      <section role="alert">
        <h1>This page could not be shown</h1>
        <p>
          The server may have been upgraded, or not been reached, since you opened the console.
          Loading it again usually helps.
        </p>
        <button type="button" className="primary" onClick={() => window.location.reload()}>
          Load again
        </button>
      </section>
    );
  }
}
