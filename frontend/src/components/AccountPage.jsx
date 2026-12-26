import React, { useCallback, useEffect, useState } from "react";
import Button from "./ui/Button.jsx";
import { PageHeader, Section } from "./ui/layout.jsx";
import TwoStep, { CodeField } from "./TwoStep.jsx";
import * as auth from "../api/auth.js";

function PasswordField({ id, label, ...props }) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block font-medium">
        {label}
      </label>
      <input id={id} type="password" required maxLength={128} className="field w-full" {...props} />
    </div>
  );
}

function useForm(run) {
  const [state, setState] = useState({ busy: false, message: "", failed: false });
  const submit = async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    setState({ busy: true, message: "", failed: false });
    try {
      const message = await run(new FormData(form));
      form.reset();
      setState({ busy: false, message, failed: false });
    } catch (err) {
      setState({ busy: false, message: err.message, failed: true });
    }
  };
  const note = state.message && (
    <p role={state.failed ? "alert" : "status"} className="rounded border border-ink bg-sheet px-3 py-2.5">
      {state.message}
    </p>
  );
  return { submit, note, busy: state.busy };
}

export default function AccountPage({ user, onSignOut, onDeleted }) {
  const [mfa, setMfa] = useState(null);
  const loadMfa = useCallback(() => auth.mfaStatus().then(setMfa, () => setMfa({ enabled: false, recovery_codes_left: 0 })), []);
  useEffect(() => {
    loadMfa();
  }, [loadMfa]);

  const change = useForm(async (data) => {
    if (data.get("new") !== data.get("repeat")) throw new Error("The two new passwords are different.");
    await auth.changePassword(data.get("current"), data.get("new"), data.get("code") || "");
    return "Your password is changed. Other devices were signed out.";
  });
  const removal = useForm(async (data) => {
    await auth.deleteAccount(data.get("password"), data.get("code") || "");
    onDeleted();
    return "Your account is deleted.";
  });

  return (
    <div className="max-w-4xl space-y-10">
      <PageHeader title={user.username} actions={<Button onClick={onSignOut}>Sign out</Button>}>
        Your scans, comparisons and reports are visible only to you.
      </PageHeader>
      <TwoStep status={mfa} onChange={loadMfa} username={user.username} />
      <div className="grid gap-10 md:grid-cols-2">
        <Section title="Change your password">
          <form onSubmit={change.submit} className="space-y-4 pt-1">
            {/* Lets password managers save the new password under the right name. */}
            <input type="text" name="username" autoComplete="username" value={user.username} readOnly hidden />
            <PasswordField id="current" name="current" label="Current password" autoComplete="current-password" />
            <PasswordField id="new" name="new" label="New password, at least 10 characters" autoComplete="new-password" minLength={10} />
            <PasswordField id="repeat" name="repeat" label="New password again" autoComplete="new-password" minLength={10} />
            {mfa?.enabled && <CodeField id="change-code" />}
            {change.note}
            <Button type="submit" variant="primary" disabled={change.busy}>
              Change password
            </Button>
          </form>
        </Section>
        <Section title="Delete your account">
          <form onSubmit={removal.submit} className="space-y-4 pt-1">
            <p className="text-ink-2">
              Deletes your account with all its scans, comparisons and reports at once. This cannot be undone. Download
              the reports you want to keep first.
            </p>
            <PasswordField id="delete-password" name="password" label="Your password" autoComplete="current-password" />
            {mfa?.enabled && <CodeField id="delete-code" />}
            {removal.note}
            <Button type="submit" disabled={removal.busy}>
              Delete account and data
            </Button>
          </form>
        </Section>
      </div>
    </div>
  );
}
