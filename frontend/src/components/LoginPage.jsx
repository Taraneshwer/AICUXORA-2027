import React, { useState } from "react";
import { LoaderCircle } from "lucide-react";
import Button from "./ui/Button.jsx";
import { CodeField } from "./TwoStep.jsx";
import * as auth from "../api/auth.js";

const MIN_PASSWORD = 10;

function Field({ id, label, hint, ...props }) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block font-medium">
        {label}
      </label>
      <input id={id} required aria-describedby={hint ? `${id}-hint` : undefined} className="field w-full" {...props} />
      {hint && (
        <p id={`${id}-hint`} className="mt-1 text-sm text-ink-2">
          {hint}
        </p>
      )}
    </div>
  );
}

/** `optional`: the hosted site, where scanning also works without an account. */
export default function LoginPage({ onSignedIn, optional = false }) {
  const [creating, setCreating] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [needsCode, setNeedsCode] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSignedIn(await (creating ? auth.register(username.trim(), password) : auth.login(username.trim(), password, code)));
    } catch (err) {
      if (err.code === "mfa_required") setNeedsCode(true);
      else setError(err.message);
      setCode("");
      setBusy(false);
    }
  };

  const change = () => {
    setCreating(!creating);
    setNeedsCode(false);
    setPassword("");
    setError("");
  };

  return (
    <main className="grid min-h-svh lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <div className="on-dark flex flex-col justify-between gap-10 bg-bar px-6 py-8 text-bar-ink sm:px-12 lg:py-12">
        <p className="flex items-center gap-2 text-lg font-semibold tracking-tight">
          <svg viewBox="3 3 10 10" className="h-4 w-4" aria-hidden="true">
            <path fill="currentColor" d="M3 3h10v2H3zM3 7h3v2H3zM10 7h3v2h-3zM3 11h10v2H3z" />
            <path className="fill-amber" d="M7 7h2v2H7z" />
          </svg>
          FirmScope
        </p>
        <div className="max-w-xl">
          <h1 className="text-3xl tracking-tight">Know what is inside a firmware update before it ships</h1>
          <p className="mt-3 text-bar-muted">
            Known vulnerabilities, backdoor indicators, exposed secrets and weak settings, found without running the
            firmware.
          </p>
        </div>
        <p className="hidden text-sm text-bar-muted lg:block">Your scans, comparisons and reports are visible only to you.</p>
      </div>
      <div className="flex items-start px-6 py-10 sm:px-12 lg:items-center">
        <form onSubmit={submit} className="w-full max-w-sm space-y-5">
          <h2 className="text-2xl tracking-tight">{creating ? "Create an account" : "Sign in"}</h2>
          <Field
            id="username"
            label="Username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            autoFocus
            maxLength={32}
            minLength={creating ? 3 : undefined}
            pattern={creating ? "[A-Za-z0-9._\\-]+" : undefined}
            title={creating ? "Letters, digits, dot, underscore and hyphen" : undefined}
            hint={creating ? "3 to 32 letters, digits, dots, underscores or hyphens." : ""}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <div>
            <Field
              id="password"
              label="Password"
              type={show ? "text" : "password"}
              autoComplete={creating ? "new-password" : "current-password"}
              maxLength={128}
              minLength={creating ? MIN_PASSWORD : undefined}
              hint={creating ? `At least ${MIN_PASSWORD} characters. It cannot be recovered, so keep it safe.` : ""}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <label className="mt-2 inline-flex items-center gap-2 py-1 text-sm">
              <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} className="h-4 w-4 accent-petrol" />
              Show password
            </label>
          </div>
          {needsCode && <CodeField value={code} onChange={(e) => setCode(e.target.value)} autoFocus />}
          {error && (
            <p role="alert" className="rounded border border-ink bg-sheet px-3 py-2.5">
              {error}
            </p>
          )}
          <Button type="submit" variant="primary" disabled={busy} className="w-full">
            {busy && <LoaderCircle className="h-4 w-4 animate-spin" aria-hidden="true" />}
            {creating ? "Create account" : "Sign in"}
          </Button>
          <p className="text-ink-2">
            {creating ? "Already have an account?" : "New here?"}{" "}
            <button type="button" onClick={change} className="link py-1 font-medium">
              {creating ? "Sign in" : "Create an account"}
            </button>
          </p>
          {creating && (
            <p className="text-sm text-ink-2">
              By creating an account you accept the{" "}
              <a href="#/privacy" target="_blank" rel="noreferrer" className="link">
                privacy and terms page
              </a>
              .
            </p>
          )}
          {optional && (
            <p>
              <a href="#/overview" className="link">
                Continue without an account
              </a>
            </p>
          )}
        </form>
      </div>
    </main>
  );
}
