import React from "react";
import { CircleAlert, LoaderCircle, Search } from "lucide-react";

export function PageHeader({ title, children, actions }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="break-words text-2xl tracking-tight">{title}</h1>
        {children && <div className="mt-1 max-w-3xl text-ink-2">{children}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Section({ title, note, actions, children, className = "" }) {
  return (
    <section className={className}>
      <div className="mb-2 flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div>
          <h2 className="text-lg">{title}</h2>
          {note && <p className="max-w-3xl text-sm text-ink-2">{note}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** Two-column fact list. items: [label, value] pairs; empty values are skipped. */
export function Facts({ items, className = "" }) {
  return (
    <dl className={`grid grid-cols-[max-content_minmax(0,1fr)] gap-x-5 gap-y-1 text-sm ${className}`}>
      {items
        .filter(([, value]) => value !== null && value !== undefined && value !== "")
        .map(([label, value]) => (
          <React.Fragment key={label}>
            <dt className="text-ink-2">{label}</dt>
            <dd className="min-w-0 break-words">{value}</dd>
          </React.Fragment>
        ))}
    </dl>
  );
}

/** `unknown` adds the hatch edge used everywhere for incomplete information. */
export function Notice({ title, children, unknown = false, action, role }) {
  return (
    <div role={role} className="flex overflow-hidden rounded border border-ink bg-sheet">
      {unknown ? (
        <div className="hatch w-3 shrink-0 border-r border-ink" aria-hidden="true" />
      ) : (
        <CircleAlert className="ml-3 mt-3 h-4 w-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
      )}
      <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-3 px-3 py-2.5">
        <div className="min-w-0 max-w-4xl break-words">
          {title && <strong className="font-semibold">{title}</strong>}
          {children && <div className="text-ink-2">{children}</div>}
        </div>
        {action}
      </div>
    </div>
  );
}

export function Loading({ children }) {
  return (
    <p role="status" className="flex items-center gap-2 py-6 text-ink-2">
      <LoaderCircle className="h-4 w-4 animate-spin" strokeWidth={1.75} aria-hidden="true" />
      {children}
    </p>
  );
}

export function SearchField({ value, onChange, label, className = "" }) {
  return (
    <div className={`relative ${className}`}>
      <Search
        className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-3"
        strokeWidth={1.75}
        aria-hidden="true"
      />
      <input
        type="search"
        aria-label={label}
        placeholder={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="field w-full pl-9"
      />
    </div>
  );
}
