/** Values kept in the browser (localStorage), as JSON. */

/** A saved value; null when there is none or it isn't valid JSON. */
export function savedValue(key: string): unknown {
  try {
    return JSON.parse(localStorage.getItem(key) ?? "null");
  } catch {
    return null;
  }
}

export function saveValue(key: string, value: unknown): void {
  localStorage.setItem(key, JSON.stringify(value));
}
