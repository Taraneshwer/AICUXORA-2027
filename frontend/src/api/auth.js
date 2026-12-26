/** Accounts, on a local install and on the hosted site. The session is an HttpOnly cookie that scripts cannot read. */
const BASE = "/api/auth";

/** Sent with every change, so that another website cannot trigger one with the user's cookie. */
export const WRITE_HEADERS = { "X-FirmScope": "1" };

/** Fired when the server no longer accepts the session. */
export const SIGNED_OUT = "firmscope:signed-out";

async function send(path, body, method = "POST") {
  const res = await fetch(`${BASE}/${path}`, {
    method,
    headers: { "Content-Type": "application/json", ...WRITE_HEADERS },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof data.detail === "string" ? data.detail : `The request failed (HTTP ${res.status}).`;
    throw Object.assign(new Error(detail), { code: data.code });
  }
  return data;
}

export async function me() {
  const res = await fetch(`${BASE}/me`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export const login = async (username, password, code = "") => (await send("login", { username, password, code })).user;
export const register = async (username, password) => (await send("register", { username, password })).user;
export const logout = () => send("logout");
/** Proves the session to the scan service, whose WebSocket is on another host. Works once. */
export const ticket = async () => (await send("ticket")).ticket;
/** Deletes the account with everything it holds. */
export const deleteAccount = (password, code = "") => send("account", { password, code }, "DELETE");
export const changePassword = (current, next, code = "") => send("password", { current, new: next, code });

/* ---- Two-step sign-in ---- */
export async function mfaStatus() {
  const res = await fetch(`${BASE}/mfa`);
  if (!res.ok) throw new Error("The state of two-step sign-in could not be loaded.");
  return res.json(); // { enabled, recovery_codes_left }
}
export const startMfa = (password) => send("mfa/setup", { password }); // { secret, uri }
export const enableMfa = async (code) => (await send("mfa/enable", { code })).recovery_codes;
export const disableMfa = (password, code) => send("mfa/disable", { password, code });
