/**
 * Make functions callable from the templates' inline handlers (`onclick="saveStatus(…)"`):
 * module scripts don't create globals.
 *
 * Module scripts run deferred, after the page is parsed but before DOMContentLoaded: inline
 * code calling these functions while the page loads must wait for DOMContentLoaded (or
 * jQuery's `$(document).ready`).
 */
export function expose(functions: Record<string, (...args: never[]) => unknown>): void {
  Object.assign(window, functions);
}
