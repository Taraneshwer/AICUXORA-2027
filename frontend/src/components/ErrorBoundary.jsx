import React from "react";
import Button from "./ui/Button.jsx";

/** Last resort when a page fails to draw: says so instead of leaving a blank screen. */
export default class ErrorBoundary extends React.Component {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="mx-auto max-w-xl px-6 py-20">
        <h1 className="text-2xl tracking-tight">This page could not be shown</h1>
        <p className="mb-5 mt-2 text-ink-2">
          Something went wrong in the dashboard. Your saved scans are not affected, and this says nothing about any
          firmware.
        </p>
        <Button variant="primary" onClick={() => window.location.reload()}>
          Reload the page
        </Button>
      </div>
    );
  }
}
