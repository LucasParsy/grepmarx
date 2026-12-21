/**
 * Make functions callable from the templates' inline handlers (`onclick="saveStatus(…)"`):
 * module scripts don't create globals.
 *
 * Module scripts run deferred, after the page is parsed but before DOMContentLoaded: the
 * functions exist once the page is parsed, before any user action.
 */
export function expose(functions: Record<string, (...args: never[]) => unknown>): void {
  Object.assign(window, functions);
}
