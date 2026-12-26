import React from "react";
import { PageHeader, Section } from "./ui/layout.jsx";
import { DEMO_MODE } from "../api/client.js";

const REPO = "https://github.com/Taraneshwer/AICUXORA-2027";

const HOSTED = [
  ["Firmware you upload", "Sent encrypted to the scan service on Vercel in Mumbai, read there, and deleted when the scan ends. It is never run, shared or used for anything else."],
  ["Results without an account", "Kept only in this browser. Clearing the browser's site data deletes them."],
  ["Results with an account", "Kept in a Turso database in Mumbai and shown only to you, until you delete them or your account."],
  ["Account", "Your username and a scrypt hash of your password. No email address, name or phone number. With two-step sign-in, also the key your app uses and hashes of your recovery codes."],
  ["Archive passwords", "Used once in memory to unpack the file. Never stored or logged."],
  ["Cookies", "Two, only after you sign in: one keeps you signed in, the other recognises your browser so that wrong guesses by others cannot lock you out. No advertising, tracking or analytics, so there is no cookie banner."],
  ["Hosting provider", "Vercel handles visitors' network addresses to deliver the site and stop abuse. FirmScope does not store them with your account."],
];

const LOCAL = [
  ["Everything you scan", "Stays on the computer that runs FirmScope: uploaded files, results and reports. Scans use no internet connection."],
  ["Account", "Your username and a scrypt hash of your password, in the local database. With two-step sign-in, also the key your app uses and hashes of your recovery codes. Whoever administers this computer can read that database."],
  ["Archive passwords", "Used once in memory to unpack the file. Never stored or logged."],
  ["Cookies", "Two: one keeps you signed in, the other recognises your browser so that wrong guesses by others cannot lock you out."],
];

export default function PrivacyPage({ user }) {
  return (
    <div className="max-w-4xl space-y-9">
      <PageHeader title="Privacy and terms">
        What FirmScope keeps, where, and what you agree to. FirmScope is a student project by team aerofiesta, Chennai
        Institute of Technology. Last changed 26 December 2026.
      </PageHeader>
      <Section title="Your data">
        <dl className="space-y-4 pt-1">
          {(DEMO_MODE ? HOSTED : LOCAL).map(([term, text]) => (
            <div key={term} className="grid gap-x-6 gap-y-0.5 sm:grid-cols-[14rem_minmax(0,1fr)]">
              <dt className="font-medium">{term}</dt>
              <dd className="text-ink-2">{text}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-3">
          {user ? (
            <>
              You can delete your account and everything in it on the{" "}
              <a href="#/account" className="link">
                account page
              </a>
              .
            </>
          ) : (
            "Signed-in users can delete their account and everything in it on the account page."
          )}
        </p>
      </Section>
      <Section title="Terms of use">
        <ul className="list-disc space-y-2 pl-5 pt-1 marker:text-ink-3">
          <li>Upload only firmware that you own or are allowed to analyse.</li>
          {DEMO_MODE && <li>Do not upload confidential firmware here. Scan it with FirmScope on your own computer.</li>}
          <li>
            Results come from static analysis. Findings can be wrong, and a scan without findings does not prove that
            firmware is safe. Check them before you act on them.
          </li>
          <li>Do not use the results to attack devices or systems you have no permission to test.</li>
          <li>The service is free and comes without a warranty. It can change, be limited or stop.</li>
        </ul>
      </Section>
      <p>
        Questions or a security problem to report? Open an issue on{" "}
        <a href={`${REPO}/issues`} target="_blank" rel="noreferrer" className="link">
          the project's GitHub page
        </a>
        . Do not put passwords or private firmware in it.
      </p>
    </div>
  );
}
