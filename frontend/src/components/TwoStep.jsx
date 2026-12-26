import React, { useEffect, useMemo, useState } from "react";
import qrcode from "qrcode-generator";
import Button from "./ui/Button.jsx";
import { Loading, Section } from "./ui/layout.jsx";
import * as auth from "../api/auth.js";
import { downloadText } from "../utils/download.js";

/** Drawn in the browser: the secret is never sent to a QR code service. */
function QrCode({ text }) {
  const { size, path } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    let d = "";
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) d += `M${x} ${y}h1v1h-1z`;
    return { size: n, path: d };
  }, [text]);
  // Black on white in both themes, because scanners need it.
  return (
    <svg viewBox={`-3 -3 ${size + 6} ${size + 6}`} role="img" aria-label="QR code for your authenticator app" shapeRendering="crispEdges" className="h-48 w-48 shrink-0 rounded">
      <path fill="#fff" d={`M-3 -3h${size + 6}v${size + 6}h-${size + 6}z`} />
      <path fill="#000" d={path} />
    </svg>
  );
}

export function CodeField({ id = "code", label = "Code from your authenticator app", hint = "Six digits, or one of your recovery codes.", ...props }) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block font-medium">
        {label}
      </label>
      <input id={id} name="code" required autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} maxLength={20} aria-describedby={`${id}-hint`} className="field w-full font-mono" {...props} />
      <p id={`${id}-hint`} className="mt-1 text-sm text-ink-2">
        {hint}
      </p>
    </div>
  );
}

export default function TwoStep({ status, onChange, username }) {
  const [step, setStep] = useState("start"); // start | scan | codes
  const [setup, setSetup] = useState(null);
  const [codes, setCodes] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => setError(""), [step]);

  const run = (work) => async (e) => {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    setBusy(true);
    setError("");
    try {
      await work(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const problem = error && (
    <p role="alert" className="rounded border border-ink bg-sheet px-3 py-2.5">
      {error}
    </p>
  );
  const password = (
    <div>
      <label htmlFor="mfa-password" className="mb-1 block font-medium">
        Your password
      </label>
      <input id="mfa-password" name="password" type="password" required maxLength={128} autoComplete="current-password" className="field w-full" />
    </div>
  );

  let body;
  if (!status) body = <Loading>Checking two-step sign-in</Loading>;
  else if (step === "codes")
    body = (
      <div className="space-y-4">
        <p>
          <strong className="font-semibold">Two-step sign-in is on.</strong> Save these recovery codes now. Each one replaces
          the app once if you lose your phone. They are not shown again.
        </p>
        <ul className="grid max-w-sm grid-cols-2 gap-x-6 gap-y-1 rounded bg-well px-4 py-3 font-mono">
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => downloadText("firmscope-recovery-codes.txt", `FirmScope recovery codes for ${username}\nEach code works once.\n\n${codes.join("\n")}\n`)}>
            Download codes
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              setCodes([]);
              setStep("start");
            }}
          >
            I saved them
          </Button>
        </div>
      </div>
    );
  else if (step === "scan")
    body = (
      <form
        onSubmit={run(async (data) => {
          setCodes(await auth.enableMfa(data.get("code")));
          setSetup(null);
          setStep("codes");
          onChange();
        })}
        className="flex flex-col gap-6 sm:flex-row"
      >
        <QrCode text={setup.uri} />
        <div className="max-w-sm space-y-4">
          <p>
            Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator or Aegis. Or type this
            key into the app:
          </p>
          <p className="wrap-any font-mono">{setup.secret.match(/.{1,4}/g).join(" ")}</p>
          <CodeField id="mfa-code" label="Code the app shows now" hint="Six digits. They change every 30 seconds." inputMode="numeric" autoFocus />
          {problem}
          <div className="flex gap-2">
            <Button type="submit" variant="primary" disabled={busy}>
              Turn on
            </Button>
            <Button onClick={() => setStep("start")}>Cancel</Button>
          </div>
        </div>
      </form>
    );
  else if (status.enabled)
    body = (
      <form
        onSubmit={run(async (data) => {
          await auth.disableMfa(data.get("password"), data.get("code"));
          onChange();
        })}
        className="max-w-sm space-y-4"
      >
        <p>
          <strong className="font-semibold">On.</strong> Signing in needs your password and a code from your app.{" "}
          {status.recovery_codes_left} of 10 recovery codes left.
        </p>
        {password}
        <CodeField id="mfa-off-code" />
        {problem}
        <Button type="submit" disabled={busy}>
          Turn off two-step sign-in
        </Button>
      </form>
    );
  else
    body = (
      <form
        onSubmit={run(async (data) => {
          setSetup(await auth.startMfa(data.get("password")));
          setStep("scan");
        })}
        className="max-w-sm space-y-4"
      >
        <p>
          <strong className="font-semibold">Off.</strong> With it on, a stolen password alone cannot open your account: signing
          in also needs a code from an app on your phone.
        </p>
        {password}
        {problem}
        <Button type="submit" variant="primary" disabled={busy}>
          Set up two-step sign-in
        </Button>
      </form>
    );
  return <Section title="Two-step sign-in (MFA)">{body}</Section>;
}
