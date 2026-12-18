/**
 * Copyright (c) 2021 - present Orange Cyberdefense
 *
 * Scripts of every page (loaded by base.html and base-fullscreen.html): project upload,
 * dark mode, scan progress, detail modals, removal confirmations, DataTables selection.
 */

import { byId, fetchHtml } from "./lib/dom";
import { expose } from "./lib/expose";

// ------------ New project form

/** Upload the new project form (with its progress bar), then go to the scan form. */
function ajaxCreateProject(el: HTMLElement): void {
  const form = el.parentNode as HTMLFormElement;
  byId("upload-progress-container").style.display = "flex";
  // XMLHttpRequest, not fetch: fetch doesn't report upload progress
  const request = new XMLHttpRequest();
  request.upload.addEventListener("progress", (e) => {
    if (e.loaded === e.total) {
      animateUploadProgress();
    } else {
      updateUploadProgress(Math.floor((e.loaded / e.total) * 100));
    }
  });
  request.onreadystatechange = () => {
    if (request.readyState !== XMLHttpRequest.DONE) {
      return;
    }
    if (request.status === 200) {
      document.location = `/analysis/scans/new/${request.responseText}`;
    } else {
      resetUploadProgress();
      byId("upload-error-container").style.display = "flex";
      byId("upload-error").innerText = request.responseText;
    }
  };
  request.open("POST", form.action);
  request.send(new FormData(form));
}

function setUploadProgress(percent: number, text?: string): void {
  const progress = byId("upload-progress");
  progress.setAttribute("style", `width:${percent}%`);
  progress.setAttribute("aria-valuenow", String(percent));
  if (text !== undefined) {
    progress.innerText = text;
  }
}

function animateUploadProgress(): void {
  setUploadProgress(100, "Creating project...");
  byId("upload-progress").classList.add("progress-bar-striped", "progress-bar-animated");
}

function updateUploadProgress(percent: number): void {
  setUploadProgress(percent, `Uploading ${percent}%`);
}

function resetUploadProgress(): void {
  byId("upload-progress-container").style.display = "none";
  byId("upload-progress").classList.remove("progress-bar-striped", "progress-bar-animated");
  setUploadProgress(0);
}

function showSelectedFile(el: HTMLInputElement): void {
  const file = el.files?.[0];
  if (file !== undefined) {
    byId("source-archive-text").innerText = file.name;
  }
}

// ------------ Switch dark mode

function switchTheme(): void {
  const dark = document.body.classList.toggle("dark-mode");
  const navbar = byId("main-navbar");
  navbar.classList.toggle("navbar-gray-dark", dark);
  navbar.classList.toggle("navbar-dark", dark);
  navbar.classList.toggle("navbar-white", !dark);
  navbar.classList.toggle("navbar-light", !dark);
  // Save the preference server-side
  void fetch("/switch-theme");
}

// ------------ Projects auto-refresh

const PROGRESS_INTERVAL_MS = 5000;

/** Follow the progress of the analyses shown on the page (`.check-status` elements, whose
 * id is the project id); reload the projects list when one ends. */
function checkAnalysisProgress(): void {
  for (const element of document.querySelectorAll(".check-status")) {
    const id = element.getAttribute("id");
    const check = async (): Promise<void> => {
      try {
        const response = await fetch(`/projects/${id}/progress`);
        const progress = (await response.json()) as number;
        updateAnalysisProgress(`progress-${id}`, progress);
        if (progress >= 100) {
          clearInterval(interval);
          document.location = "/projects";
        }
      } catch (error) {
        console.error("Error checking status:", error);
      }
    };
    const interval = setInterval(check, PROGRESS_INTERVAL_MS);
    void check();
  }
}

/** Show an analysis' progress: a percentage, or -1 while it is pending. */
function updateAnalysisProgress(progressId: string, progress: number): void {
  const bar = byId(progressId);
  const text = byId(`${progressId}-text`);
  const percent = progress === -1 ? 100 : progress;
  bar.setAttribute("style", `width:${percent}%`);
  bar.setAttribute("aria-valuenow", String(percent));
  text.innerText = progress === -1 ? "Pending" : `${progress}%`;
}

// ------------ Detail modals

async function ajaxRuleDetails(_el: unknown, ruleId: string): Promise<void> {
  byId("modal-rule-details").innerHTML = await fetchHtml(`/rules/details/${ruleId}`);
}

async function ajaxVulnerableDependencyDetails(_el: unknown, vulnDepId: string): Promise<void> {
  byId("modal-vulnerable-dependency-details").innerHTML = await fetchHtml(
    `/analysis/dependencies/details/${vulnDepId}`,
  );
}

// ------------ Rules sync

/** Synchronize the rules, then show the result page (whatever the outcome). */
async function ajaxSyncRules(): Promise<void> {
  byId("confirm-sync-button").setAttribute("disabled", "true");
  try {
    await fetch("/rules/sync");
  } finally {
    document.location = "/rules/sync_success";
  }
}

// ------------ Removal confirmation modals

/** Show the removal overlay, then go to the project removal URL. */
async function ajaxDeleteProject(projectId: string): Promise<void> {
  byId("overlay-modal-delete").classList.remove("d-none");
  byId("confirm-project-removal-button").setAttribute("disabled", "true");
  try {
    await fetch("/projects");
  } finally {
    document.location = `/projects/remove/${projectId}`;
  }
}

/** Make a button of a confirmation modal go to a location. */
function setConfirmAction(buttonId: string, location: string): void {
  byId(buttonId).onclick = () => {
    document.location = location;
  };
}

function setConfirmProjectDelete(buttonId: string, projectId: string): void {
  byId(buttonId).onclick = () => {
    void ajaxDeleteProject(projectId);
  };
}

// ------------ DataTables with checkboxes

/*
 * Only the checkboxes of the DataTable's current page are sent when the form is submitted:
 * a hidden input `#datatable-selection` keeps the comma-separated ids of the selected
 * lines instead.
 *
 * Prerequisites: one DataTable per page, in the page's `dataTable` variable; the form has
 * the hidden `#datatable-selection` field.
 */

function selection(): HTMLInputElement {
  return byId<HTMLInputElement>("datatable-selection");
}

function selectedIds(): string[] {
  return selection().value.split(",");
}

function setSelectedIds(ids: string[]): void {
  selection().setAttribute("value", ids.join(","));
}

/** Check a line's checkbox and add its id to the selection. */
function selectLine(el: HTMLInputElement): void {
  el.checked = true;
  setSelectedIds([...selectedIds(), el.id]);
}

/** Uncheck a line's checkbox and remove its id from the selection. */
function deselectLine(el: HTMLInputElement): void {
  el.checked = false;
  const ids = selectedIds();
  const index = ids.indexOf(el.id);
  if (index !== -1) {
    ids.splice(index, 1);
  }
  setSelectedIds(ids);
}

/** Add or remove a line from the selection, as its checkbox is now. */
function toggleLine(el: HTMLInputElement): void {
  if (el.checked) {
    selectLine(el);
  } else {
    deselectLine(el);
  }
}

function isSelectedLine(el: HTMLInputElement): boolean {
  return selectedIds().includes(el.id);
}

/** Checkbox of a DataTable line (in its first cell). */
function lineCheckbox(row: HTMLTableRowElement): HTMLInputElement | undefined {
  const node = row.children[0]?.childNodes[1];
  return node instanceof HTMLInputElement ? node : undefined;
}

/** Check all the lines of the current DataTable page, or uncheck them all if they all are. */
function switchPageSelection(): void {
  if (window.dataTable === undefined) {
    return;
  }
  const checkboxes = Array.from(window.dataTable.DataTable().rows({ page: "current" }).nodes())
    .map(lineCheckbox)
    .filter((checkbox) => checkbox !== undefined);
  const allChecked = checkboxes.every((checkbox) => checkbox.checked);
  for (const checkbox of checkboxes) {
    // Deselect first, so a line is never in the selection twice
    deselectLine(checkbox);
    if (!allChecked) {
      selectLine(checkbox);
    }
  }
}

/** Check the lines' checkboxes from the selection (after a DataTable redraw). */
function refreshSelectedLines(): void {
  for (const checkbox of document.querySelectorAll<HTMLInputElement>(".datatable-checkbox")) {
    checkbox.checked = isSelectedLine(checkbox);
  }
}

expose({
  ajaxCreateProject,
  showSelectedFile,
  switchTheme,
  checkAnalysisProgress,
  ajaxRuleDetails,
  ajaxVulnerableDependencyDetails,
  ajaxSyncRules,
  setConfirmAction,
  setConfirmProjectDelete,
  toggleLine,
  switchPageSelection,
  refreshSelectedLines,
});
