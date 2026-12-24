import { useEffect, useMemo, useState } from "react";

/**
 * Hash routes ("#/scans/<id>?with=<id>") keep every scan and comparison linkable
 * and the back button working, without server-side rewrites.
 */
function parse(hash) {
  const [path, query = ""] = hash.replace(/^#\/?/, "").split("?");
  const [section = "", id = ""] = path.split("/").map(decodeURIComponent);
  return { section, id, params: new URLSearchParams(query) };
}

export function href(section, id = "", params = null) {
  const path = id ? `${section}/${encodeURIComponent(id)}` : section;
  return `#/${path}${params ? `?${new URLSearchParams(params)}` : ""}`;
}

export function navigate(section, id, params) {
  window.location.hash = href(section, id, params);
}

export function useHashRoute() {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const onChange = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return useMemo(() => {
    try {
      return parse(hash);
    } catch {
      return { section: "", id: "", params: new URLSearchParams() };
    }
  }, [hash]);
}
