/** Small DOM helpers shared by the page scripts. */

/** The element with this id; throws if the page doesn't have it (a template / script mismatch). */
export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) {
    throw new Error(`#${id} not found in the page`);
  }
  return element as T;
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
