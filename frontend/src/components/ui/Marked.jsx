import React, { createContext, useContext } from "react";

/** The current search text; `Marked` highlights it wherever it appears. */
export const SearchText = createContext("");

export function Marked({ children }) {
  const query = useContext(SearchText).trim().toLowerCase();
  const text = String(children ?? "");
  if (!query) return text;
  const parts = [];
  const lower = text.toLowerCase();
  let from = 0;
  for (let at = lower.indexOf(query); at !== -1; at = lower.indexOf(query, from)) {
    parts.push(text.slice(from, at), <mark key={at}>{text.slice(at, at + query.length)}</mark>);
    from = at + query.length;
  }
  parts.push(text.slice(from));
  return parts;
}
