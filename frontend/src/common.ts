/**
 * Copyright (c) 2021 - present Orange Cyberdefense
 *
 * Scripts and styles of every page: imported first by each page entry (src/pages/), or
 * loaded alone by the pages without a script of their own. Libraries (jQuery, Bootstrap,
 * AdminLTE), icon fonts, flash messages, project upload, dark mode, scan progress, detail
 * modals, removal confirmations.
 */

import "../vendor/adminlte/adminlte.min.css";
import "@fortawesome/fontawesome-free/css/all.min.css";
import "devicon/devicon.min.css";
import $ from "jquery";
import "bootstrap/dist/js/bootstrap.bundle.js";
import "../vendor/adminlte/adminlte.min.js";
import { byId, fetchHtml } from "./lib/dom";
import { expose } from "./lib/expose";

// ------------ Flash messages

/** Toast of each flash message category (others aren't shown). */
const FLASH_TOASTS: Record<string, AdminLteToast> = {
  success: { class: "bg-success", title: "Done", subtitle: "Operation succeeded" },
  warning: { class: "bg-warning", title: "Warning", autohide: false },
  error: { class: "bg-danger", title: "Error", subtitle: "Operation failed" },
};

/** Show the flash messages (toasts.html: hidden `[data-flash]` elements holding the
 * message's HTML) as AdminLTE toasts. */
function showFlashMessages(): void {
  for (const element of document.querySelectorAll<HTMLElement>("[data-flash]")) {
    const toast = FLASH_TOASTS[element.dataset.flash ?? ""];
    if (toast !== undefined) {
      $(document).Toasts("create", { ...toast, body: element.innerHTML });
    }
  }
}

showFlashMessages();

/** Show a message (plain text) as a toast, like a flash message of the same category;
 * success toasts hide after a few seconds. */
export function showToast(category: "success" | "warning" | "error", text: string): void {
  const body = document.createElement("div");
  body.textContent = text;
  $(document).Toasts("create", {
    autohide: category === "success",
    delay: 4000,
    ...FLASH_TOASTS[category]!,
    body: body.innerHTML,
  });
}

/** Show (and log) an error as a toast: what failed, and why. */
export function showError(what: string, error: unknown): void {
  console.error(what, error);
  showToast("error", `${what}: ${error instanceof Error ? error.message : String(error)}`);
}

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
export function checkAnalysisProgress(): void {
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

expose({
  ajaxCreateProject,
  showSelectedFile,
  switchTheme,
  ajaxRuleDetails,
  ajaxVulnerableDependencyDetails,
  ajaxSyncRules,
  setConfirmAction,
  setConfirmProjectDelete,
});
