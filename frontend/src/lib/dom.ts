/** Small DOM helpers shared by the page scripts. */

/** The element with this id; throws if the page doesn't have it (a template / script mismatch). */
export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) {
    throw new Error(`#${id} not found in the page`);
  }
  return element as T;
}

/** A new element, with its classes and text. */
export function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

/** GET a page fragment (HTML), whatever its HTTP status. */
export async function fetchHtml(url: string): Promise<string> {
  const response = await fetch(url);
  return response.text();
}

/** Data a template renders for the page script, as JSON in an element:
 * `<script type="application/json" id="…">{{ data | tojson }}</script>`. */
export function jsonData<T>(id: string): T {
  return JSON.parse(byId(id).textContent ?? "") as T;
}

/** POST a JSON body and return the JSON answer; throws an Error with the answer's `error`
 * message (or the HTTP status) when the request fails. */
export async function postJson<T>(url: string, body: unknown, csrfToken?: string | null): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (csrfToken) {
    headers["X-CSRFToken"] = csrfToken;
  }
  const response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    // not JSON: an error page (session expired, server error)
  }
  if (!response.ok) {
    const message = (data as { error?: string } | null)?.error;
    throw new Error(message ?? `HTTP ${response.status}`);
  }
  return data as T;
}
